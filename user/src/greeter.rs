//! Prototype: a third-party protocol, `dev.adkos.example.greeter`, spoken on
//! a channel whose header carries [`NAMED`] and whose `hello` names it. Its
//! one method, `pass`, sends up to [`MAX_HANDLES`] handles and gets the same
//! handles back, so that a client can time what each handle a message moves
//! costs.

use adkos_abi::MAX_HANDLES;
use adkos_wire::control::{Accepted, HELLO, Hello, Session, Welcome};
use adkos_wire::{
    Decoder, Encoder, Error as WireError, Handle, Header, Kind, MAX_MESSAGE, NAMED, Text, Wire,
    decode, message, reply,
};

use super::{Error, close, send_many, wait_many};

/// The protocol's name, which its `hello` carries.
pub const NAME: &str = "dev.adkos.example.greeter";
/// The only level the prototype speaks.
pub const LEVEL: u32 = 1;
/// The ordinal of `pass`.
pub const PASS: u32 = 1;

/// The handles a `pass` request or its answer carries.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Pass {
    handles: [u64; MAX_HANDLES],
    count: usize,
}

impl Pass {
    /// The handles listed, `None` past [`MAX_HANDLES`].
    #[must_use]
    pub fn of(listed: &[u64]) -> Option<Self> {
        let mut handles = [0; MAX_HANDLES];
        handles.get_mut(..listed.len())?.copy_from_slice(listed);
        Some(Self {
            handles,
            count: listed.len(),
        })
    }

    #[must_use]
    pub fn handles(&self) -> &[u64] {
        self.handles.get(..self.count).unwrap_or(&[])
    }
}

impl Wire<'_> for Pass {
    fn encode(&self, encoder: &mut Encoder<'_>) -> Result<(), WireError> {
        encoder.count(self.count, MAX_HANDLES)?;
        self.handles()
            .iter()
            .try_for_each(|&handle| Handle(handle).encode(encoder))
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, WireError> {
        let count = decoder.count(MAX_HANDLES)?;
        let mut pass = Self {
            count,
            ..Self::default()
        };
        for slot in pass.handles.iter_mut().take(count) {
            *slot = Handle::decode(decoder)?.0;
        }
        Ok(pass)
    }
}

fn header(kind: Kind, method: u32, transaction: u32) -> Header {
    Header {
        kind,
        protocol: NAMED,
        method,
        transaction,
    }
}

/// Sends `value` with the handles it names on `channel`.
fn send<'a, T: Wire<'a>>(channel: u64, header: Header, value: &T, level: u32) -> Result<(), Error> {
    let mut bytes = [0; MAX_MESSAGE];
    let mut handles = [0; MAX_HANDLES];
    let (len, count) =
        message(header, value, level, &mut bytes, &mut handles).map_err(|_| Error::BadCall)?;
    let body = bytes.get(..len).ok_or(Error::BadCall)?;
    send_many(channel, body, handles.get(..count).ok_or(Error::BadCall)?).map(|_| ())
}

/// A message received with its handles.
struct Received {
    bytes: [u8; MAX_MESSAGE],
    len: usize,
    handles: [u64; MAX_HANDLES],
    count: usize,
}

impl Received {
    fn wait(channel: u64) -> Result<Self, Error> {
        let mut received = Self {
            bytes: [0; MAX_MESSAGE],
            len: 0,
            handles: [0; MAX_HANDLES],
            count: 0,
        };
        (received.len, received.count) =
            wait_many(channel, &mut received.bytes, &mut received.handles)?;
        Ok(received)
    }

    fn parts(&self) -> Result<(Header, &[u8], &[u64]), Error> {
        let message = self.bytes.get(..self.len).ok_or(Error::BadAddress)?;
        let (header, body) = Header::decode(message).map_err(|_| Error::BadAddress)?;
        let handles = self.handles.get(..self.count).ok_or(Error::BadAddress)?;
        Ok((header, body, handles))
    }

    fn close_handles(&self) {
        for &handle in self.handles.get(..self.count).unwrap_or(&[]) {
            let _ = close(handle);
        }
    }
}

/// The client's side: agrees on the level with the protocol's name.
pub fn hello(channel: u64) -> Result<u32, Error> {
    let range = Hello {
        min: LEVEL,
        max: LEVEL,
        name: Some(Text(NAME)),
    };
    send(channel, header(Kind::Request, HELLO, 1), &range, 0)?;
    let received = Received::wait(channel)?;
    received.close_handles();
    let (answer, body, _) = received.parts()?;
    match reply::<Welcome>(&answer, body, &[], 0) {
        Ok(Ok(Welcome { level })) if answer.method == HELLO => Ok(level),
        _ => Err(Error::WrongObject),
    }
}

/// The client's side: passes `handles` and takes them back, in the same
/// order, into `handles`.
pub fn pass(channel: u64, handles: &mut [u64], level: u32) -> Result<(), Error> {
    let request = Pass::of(handles).ok_or(Error::BadCall)?;
    send(channel, header(Kind::Request, PASS, 2), &request, level)?;
    let received = Received::wait(channel)?;
    let (answer, body, moved) = received.parts()?;
    match reply::<Pass>(&answer, body, moved, level) {
        Ok(Ok(back)) if back.count == handles.len() => {
            handles.copy_from_slice(back.handles());
            Ok(())
        }
        _ => {
            received.close_handles();
            Err(Error::WrongObject)
        }
    }
}

/// The server's side: answers until the client closes `channel`, giving
/// every handle back. Anything but this protocol's `hello` first is refused.
pub fn serve(channel: u64) -> Result<(), Error> {
    let mut session = Session::default();
    loop {
        let received = match Received::wait(channel) {
            Err(Error::PeerClosed) => return Ok(()),
            result => result?,
        };
        let (request, body, moved) = received.parts()?;
        if request.protocol != NAMED || request.kind != Kind::Request {
            received.close_handles();
            return Err(Error::WrongObject);
        }
        let answer = |kind| Header { kind, ..request };
        match session.accept_named(Some(NAME), request.method, body, (LEVEL, LEVEL)) {
            Accepted::Hello(agreed) => {
                received.close_handles();
                match agreed {
                    Ok(welcome) => send(channel, answer(Kind::Response), &welcome, 0)?,
                    Err(code) => send(channel, answer(Kind::Error), &code, 0)?,
                }
            }
            Accepted::Serve(level) => match decode::<Pass>(body, moved, level) {
                Ok(pass) if request.method == PASS => {
                    send(channel, answer(Kind::Response), &pass, level)?;
                }
                _ => {
                    received.close_handles();
                    send(
                        channel,
                        answer(Kind::Error),
                        &adkos_wire::status::BAD_MESSAGE,
                        level,
                    )?;
                }
            },
        }
    }
}
