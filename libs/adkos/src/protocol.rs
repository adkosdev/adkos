//! Messages in the IDL wire format (`docs/wire.md`), whose types `adkos_protocols`
//! generates. The kernel moves at most one handle per message for now.
//!
//! Attack: pending PRE-2, the IDL generates a fuzz target and a proof per
//! protocol

pub use adkos_wire::control::Session;
pub use adkos_wire::control::Speaks;
use adkos_wire::control::{Accepted, Welcome};
use adkos_wire::{Header, Kind, MAX_MESSAGE, Wire, message};
use zeroize::Zeroize;

use super::lane::{self, Lane};
use super::{Error, close, send, wait_past_arguments};

/// The transaction of the calls a program makes one at a time.
pub const CALL: u32 = 1;

/// Sends what `encode` writes into a message buffer and a handle list. What
/// was written is wiped once sent, as a message may carry a secret: the
/// message, or the whole buffer when encoding failed.
pub fn send_with(
    channel: u64,
    encode: impl FnOnce(&mut [u8], &mut [u64]) -> Result<(usize, usize), adkos_wire::Error>,
) -> Result<u64, Error> {
    let mut bytes = [0; MAX_MESSAGE];
    let mut handles = [0; 1];
    let encoded = encode(&mut bytes, &mut handles).map_err(|_| Error::BadCall);
    let written = encoded.map_or(MAX_MESSAGE, |(len, _)| len.min(MAX_MESSAGE));
    let sent = encoded.and_then(|(len, count)| {
        let message = bytes.get(..len).ok_or(Error::BadCall)?;
        send(channel, message, (count == 1).then_some(handles[0]))
    });
    if let Some(used) = bytes.get_mut(..written) {
        used.zeroize();
    }
    sent
}

/// Sends like [`send_with`] on a one-way channel, waiting while it is full.
pub fn send_waiting(
    channel: u64,
    encode: impl Fn(&mut [u8], &mut [u64]) -> Result<(usize, usize), adkos_wire::Error>,
) -> Result<(), Error> {
    loop {
        match send_with(channel, &encode) {
            Err(Error::WouldBlock) => super::sleep(1),
            result => return result.map(|_| ()),
        }
    }
}

/// Waits for the next message, skipping the arguments a parent sends,
/// and returns its header, its body and the handle it carried.
pub fn wait_message(
    channel: u64,
    buffer: &mut [u8; MAX_MESSAGE],
) -> Result<(Header, &[u8], Option<u64>), Error> {
    let (len, received) = wait_past_arguments(channel, buffer)?;
    let message = buffer.get(..len).ok_or(Error::BadAddress)?;
    let (header, body) = Header::decode(message).map_err(|_| Error::BadAddress)?;
    Ok((header, body, received))
}

/// A channel a caller keeps answering while it waits for a reply, as
/// `files` serves `users` the staging partition while `users` decides on
/// the volume.
pub trait Beside {
    fn channel(&self) -> u64;
    /// Answers the message waiting on [`Beside::channel`]; false once the
    /// channel failed, which ends the serving.
    fn serve(&mut self) -> bool;
}

/// Sends a request with transaction [`CALL`] and waits for its reply.
pub fn call(
    channel: u64,
    encode: impl FnOnce(&mut [u8], &mut [u64]) -> Result<(usize, usize), adkos_wire::Error>,
    buffer: &mut [u8; MAX_MESSAGE],
) -> Result<(Header, &[u8], Option<u64>), Error> {
    call_beside(channel, encode, buffer, None)
}

/// Like [`call`], serving `beside` until the reply comes.
fn call_beside<'b>(
    channel: u64,
    encode: impl FnOnce(&mut [u8], &mut [u64]) -> Result<(usize, usize), adkos_wire::Error>,
    buffer: &'b mut [u8; MAX_MESSAGE],
    beside: Option<&mut dyn Beside>,
) -> Result<(Header, &'b [u8], Option<u64>), Error> {
    send_with(channel, encode)?;
    if let Some(beside) = beside {
        while super::wait_any(&[channel, beside.channel()], super::FOREVER)? == 1 {
            if !beside.serve() {
                break;
            }
        }
    }
    let (header, body, handle) = wait_message(channel, buffer)?;
    if header.transaction != CALL || !matches!(header.kind, Kind::Response | Kind::Error) {
        if let Some(handle) = handle {
            let _ = close(handle);
        }
        return Err(Error::WrongObject);
    }
    Ok((header, body, handle))
}

/// Answers `request` with `value` at `level`, or with an error code.
pub fn answer<'a, T: Wire<'a>>(
    channel: u64,
    request: &Header,
    result: Result<&T, u32>,
    level: u32,
) -> Result<u64, Error> {
    let reply = |kind| Header { kind, ..*request };
    send_with(channel, |bytes, handles| match result {
        Ok(value) => message(reply(Kind::Response), value, level, bytes, handles),
        Err(code) => message(reply(Kind::Error), &code, level, bytes, handles),
    })
}

/// Why a call did not succeed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault<F> {
    /// The service answered with this failure of the method.
    Failed(F),
    /// The service answered with a common status code.
    Status(u32),
    /// The call did not reach the service or its answer did not decode.
    Channel(Error),
}

/// Calls with [`CALL`] and decodes the answer as `T` at `level`, or its
/// error code with `failure`. A handle that came with the answer is kept
/// in the slot that `buffer` brings, so `T` can borrow it.
pub fn ask<'b, T: Wire<'b>, F>(
    channel: u64,
    encode: impl FnOnce(&mut [u8], &mut [u64]) -> Result<(usize, usize), adkos_wire::Error>,
    (buffer, slot): (&'b mut [u8; MAX_MESSAGE], &'b mut u64),
    level: u32,
    failure: fn(u32) -> Option<F>,
) -> Result<T, Fault<F>> {
    ask_beside(channel, encode, (buffer, slot), level, failure, None)
}

/// Like [`ask`], serving `beside` until the answer comes.
pub fn ask_beside<'b, T: Wire<'b>, F>(
    channel: u64,
    encode: impl FnOnce(&mut [u8], &mut [u64]) -> Result<(usize, usize), adkos_wire::Error>,
    (buffer, slot): (&'b mut [u8; MAX_MESSAGE], &'b mut u64),
    level: u32,
    failure: fn(u32) -> Option<F>,
    beside: Option<&mut dyn Beside>,
) -> Result<T, Fault<F>> {
    let (header, body, handle) =
        call_beside(channel, encode, buffer, beside).map_err(Fault::Channel)?;
    *slot = handle.unwrap_or_default();
    let slot: &'b u64 = slot;
    let handles = if handle.is_some() {
        core::slice::from_ref(slot)
    } else {
        &[]
    };
    let answer = adkos_wire::reply::<T>(&header, body, handles, level);
    if !matches!(answer, Ok(Ok(_)))
        && let Some(handle) = handle
    {
        let _ = close(handle);
    }
    outcome(answer, failure)
}

/// Like [`ask`], on `lane` instead of the channel; the answer comes in
/// `reply` and carries no handle.
pub fn ask_lane<'b, T: Wire<'b>, F>(
    (lane, channel): (&Lane, u64),
    encode: impl FnOnce(&mut [u8], &mut [u64]) -> Result<(usize, usize), adkos_wire::Error>,
    reply: &'b mut [u8; lane::MESSAGE],
    level: u32,
    failure: fn(u32) -> Option<F>,
) -> Result<T, Fault<F>> {
    let mut bytes = [0; MAX_MESSAGE];
    let message = encode(&mut bytes, &mut [])
        .ok()
        .and_then(|(len, _)| bytes.get(..len))
        .ok_or(Fault::Channel(Error::BadCall))?;
    let answer = lane.call(channel, message, reply).map_err(Fault::Channel)?;
    let (header, body) = Header::decode(answer).map_err(|_| Fault::Channel(Error::BadAddress))?;
    if header.transaction != CALL {
        return Err(Fault::Channel(Error::WrongObject));
    }
    outcome(adkos_wire::reply::<T>(&header, body, &[], level), failure)
}

fn outcome<T, F>(
    answer: Result<Result<T, u32>, adkos_wire::Error>,
    failure: fn(u32) -> Option<F>,
) -> Result<T, Fault<F>> {
    match answer {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(code)) => Err(failure(code).map_or(Fault::Status(code), Fault::Failed)),
        Err(_) => Err(Fault::Channel(Error::BadAddress)),
    }
}

/// Answers a `hello` through `session`, the level of `channel`, or
/// returns the level to serve `request` at.
pub fn accept(
    channel: u64,
    session: &mut Session,
    request: &Header,
    body: &[u8],
    speaks: Speaks<'_>,
) -> Result<Option<u32>, Error> {
    match session.accept(request.method, body, speaks) {
        Accepted::Serve(level) => Ok(Some(level)),
        Accepted::Hello(agreed) => {
            answer::<Welcome>(channel, request, agreed.as_ref().map_err(|code| *code), 0)
                .map(|_| None)
        }
    }
}
