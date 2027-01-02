//! The sockets that `net` has open, each on a channel of its own with its
//! level.
//!
//! Attack: pending COB-3, logic moved to libraries with host tests, fuzz and
//! mutants; what answers is attacked by `fuzz serve_internet`

use alloc::collections::BTreeMap;

use adkos_net::Stack;
use adkos_protocols::{internet, udp};
use adkos_serve::internet::{Link, Opener, Service, Sockets};
use adkos_wire::{self as wire, Header, Kind, status};

use crate::protocol::{self, Session};
use crate::{Error, MAX_MESSAGE, release, send};

/// A message from a client: its header, its body and its handle, which is closed
/// once it is answered.
type Message<'m> = (&'m Header, &'m [u8], Option<u64>);

/// What `net` has when a message comes: the stack, where frames go and the time.
#[derive(Debug)]
pub struct Now<'n, L> {
    pub stack: &'n mut Stack,
    pub link: &'n mut L,
    pub clock: u64,
}

/// Every socket that is open.
#[derive(Debug, Default)]
pub struct LentSockets {
    sockets: Sockets,
    sessions: BTreeMap<u64, Session>,
}

/// The channels of this process and the way out to the network.
struct Kernel<'l, L>(&'l mut L);

impl<L> adkos_serve::directory::Pairs for Kernel<'_, L> {
    fn pair(&mut self) -> Option<[u64; 2]> {
        let (end, given) = crate::channel().ok()?;
        Some([end, given])
    }

    fn close(&mut self, end: u64) {
        release(end);
    }
}

impl<L: Link> Link for Kernel<'_, L> {
    fn send(&mut self, frame: &[u8]) {
        self.0.send(frame);
    }
}

impl LentSockets {
    pub fn channels(&self) -> impl Iterator<Item = u64> {
        self.sockets.keys().copied()
    }

    /// Whether `owner` is that of a socket.
    #[must_use]
    pub fn has(&self, owner: adkos_net::Owner) -> bool {
        self.sockets.values().any(|socket| socket.owner() == owner)
    }

    /// Answers a message of `internet` that came from `opener` on `channel`.
    ///
    /// # Errors
    ///
    /// When the answer did not reach the client.
    pub fn answer<L: Link>(
        &mut self,
        now: Now<'_, L>,
        (channel, opener, session): (u64, Opener, &mut Session),
        (header, body, moved): Message<'_>,
    ) -> Result<(), Error> {
        let speaks = internet::speaks::<{ internet::SINCE }>();
        let level = accepted(channel, session, (header, body), speaks);
        let sent = level.and_then(|level| {
            let Some(level) = level else {
                return Ok(());
            };
            let request = internet::Request::decode(header, body, moved.as_slice(), level);
            reply(channel, header, |bytes, handles| match request {
                Ok(request) => with(&mut self.sockets, now, |service| {
                    service.answer(opener, (header, &request), (level, bytes, handles))
                }),
                Err(error) => refuse(header, error, (level, bytes)),
            })
        });
        moved.into_iter().for_each(release);
        sent
    }

    /// Answers the message that waits on the `channel` of a socket, and returns
    /// whether there was one. The socket closes when its client closed it.
    pub fn serve<L: Link>(&mut self, now: Now<'_, L>, channel: u64) -> bool {
        let mut received = [0; MAX_MESSAGE];
        let answered = match protocol::receive_message(channel, &mut received) {
            Ok((header, body, moved)) => {
                let answered = self.answer_udp(now, channel, (&header, body, moved));
                moved.into_iter().for_each(release);
                answered
            }
            Err(Error::WouldBlock) => return false,
            Err(Error::PeerClosed) => {
                self.sessions.remove(&channel);
                with(&mut self.sockets, now, |service| service.close(channel));
                Ok(())
            }
            Err(error) => Err(error),
        };
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a client that takes no answers loses them, and a closed channel is found \
                      by the next message"
        )]
        let _ = answered;
        true
    }

    fn answer_udp<L: Link>(
        &mut self,
        now: Now<'_, L>,
        channel: u64,
        (header, body, moved): Message<'_>,
    ) -> Result<(), Error> {
        let session = self.sessions.entry(channel).or_default();
        let speaks = udp::speaks::<{ udp::SINCE }>();
        let Some(level) = accepted(channel, session, (header, body), speaks)? else {
            return Ok(());
        };
        let request = udp::Request::decode(header, body, moved.as_slice(), level);
        reply(channel, header, |bytes, _| match request {
            Ok(request) => with(&mut self.sockets, now, |service| {
                service.answer_udp(channel, (header, &request), (level, bytes))
            }),
            Err(error) => refuse(header, error, (level, bytes)),
        })
    }

    /// Tells each client that waits to try again that it may. One that does not
    /// take its messages is told later.
    pub fn tell(&mut self, stack: &Stack, clock: u64) {
        for (channel, socket) in &mut self.sockets {
            let level = self.sessions.get(channel).and_then(Session::level);
            let event = udp::Event::Ready(udp::ReadyEvent::default());
            socket.tell(stack, clock, || {
                let sent = protocol::send_with(*channel, |bytes, handles| {
                    event.encode(level.unwrap_or(udp::SINCE), bytes, handles)
                });
                sent != Err(Error::WouldBlock)
            });
        }
    }
}

/// Runs `serve` on the sockets with what there is now.
fn with<L: Link, T>(
    sockets: &mut Sockets,
    Now { stack, link, clock }: Now<'_, L>,
    serve: impl FnOnce(&mut Service<'_, Kernel<'_, L>>) -> T,
) -> T {
    serve(&mut Service {
        stack,
        sockets,
        pairs: &mut Kernel(link),
        now: clock,
    })
}

/// The level to answer a request at; `None` for what needs no more answer.
fn accepted(
    channel: u64,
    session: &mut Session,
    (header, body): (&Header, &[u8]),
    speaks: protocol::Speaks<'_>,
) -> Result<Option<u32>, Error> {
    if header.kind != Kind::Request {
        return Ok(None);
    }
    protocol::accept(channel, session, header, body, speaks)
}

/// Sends what `answer` writes on `channel`, unless nobody waits for it. A handle
/// that does not reach the client is closed.
fn reply(
    channel: u64,
    header: &Header,
    answer: impl FnOnce(&mut [u8], &mut [u64]) -> Result<(usize, usize), wire::Error>,
) -> Result<(), Error> {
    let (mut bytes, mut handles) = ([0; MAX_MESSAGE], [0; 1]);
    let (len, count) = answer(&mut bytes, &mut handles).map_err(|_| Error::BadCall)?;
    let given = (count == 1).then_some(handles[0]);
    let sent = if header.transaction == 0 {
        Err(Error::BadCall)
    } else {
        let message = bytes.get(..len).unwrap_or_default();
        send(channel, message, given).map(drop)
    };
    sent.inspect_err(|_| given.into_iter().for_each(release))
}

/// Answers a request that does not decode.
fn refuse(
    header: &Header,
    error: wire::Error,
    (level, bytes): (u32, &mut [u8]),
) -> Result<(usize, usize), wire::Error> {
    let status = match error {
        wire::Error::Method => status::UNKNOWN_METHOD,
        _ => status::BAD_MESSAGE,
    };
    wire::answer(header, Err::<&u32, _>(status), level, bytes, &mut [])
}
