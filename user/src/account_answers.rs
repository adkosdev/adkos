//! How the `users` service answers a message: the request in it, the wire form
//! of each answer, and what becomes of an answer that nobody receives.
//!
//! Attack: `mutants user/src/account_answers.rs`

use alloc::string::String;
use alloc::vec::Vec;

use adkos_crypto::Secret;
use adkos_protocols::account::Request;
use adkos_wire::control::{Accepted, Session, Speaks};
use adkos_wire::{self as wire, Bytes, Handle, Header, Kind, Text, Wire, status};

use crate::account::{
    self, ClaimResponse, CreateResponse, DiskResponse, GetResponse, PasswordResponse,
    RenewRecoveryResponse, ResealResponse, SetResponse, SetupResponse, UnlockResponse,
};
use crate::{Error, MAX_MESSAGE, refusal};

type Failure = &'static str;

/// The other end of the channel a message came on.
pub trait Client {
    /// Sends `message`. A `handle` that goes with it stays with the service
    /// when this fails.
    fn answer(&self, message: &[u8], handle: Option<u64>) -> Result<(), Error>;
    fn release(&self, handle: u64);
}

/// What a request answers when it succeeds. Recovery codes, disk secrets
/// and item data leave memory wiped once the answer is sent.
#[expect(
    missing_debug_implementations,
    reason = "it holds secrets, which are never printed"
)]
pub enum Answer {
    Done,
    Pending(Secret<String>),
    Claimed(Secret<String>, u64),
    Session(u64),
    Data(Secret<Vec<u8>>),
    Sealed(usize),
    Disk(account::Disk),
    Setup {
        recovery: Secret<String>,
        secret: Secret<String>,
        account: Secret<String>,
    },
    Resealed(Secret<String>),
    Renewed(Secret<String>),
}

/// Answers one message with what `serve` answers its request; an error means
/// that the channel failed. A session nobody receives the handle of is
/// closed, which ends it.
pub fn answer_message(
    client: &impl Client,
    session: &mut Session,
    (header, body): (&Header, &[u8]),
    serve: impl FnOnce(&Request<'_>) -> Result<Answer, Failure>,
) -> Result<(), Error> {
    if header.kind != Kind::Request {
        return Ok(());
    }
    let levels = Speaks::levels(account::SINCE, account::SINCE);
    let level = match session.accept(header.method, body, levels) {
        Accepted::Serve(level) => level,
        Accepted::Hello(agreed) => {
            return send(client, header, agreed.as_ref().map_err(|code| *code));
        }
    };
    let answer = match Request::decode(header, body, &[], level) {
        Ok(request) => serve(&request),
        Err(_) if header.transaction == 0 => return Ok(()),
        Err(wire::Error::Method) => return fail(client, header, status::UNKNOWN_METHOD),
        Err(_) => return fail(client, header, status::BAD_MESSAGE),
    };
    let sent = if header.transaction == 0 {
        Ok(false)
    } else {
        reply(client, header, &answer).map(|()| true)
    };
    if let Ok(Answer::Claimed(_, session) | Answer::Session(session)) = answer
        && sent != Ok(true)
    {
        client.release(session);
    }
    sent.map(drop)
}

/// Sends `answer` to `request` in its wire form; of a failure, only its code.
fn reply(
    client: &impl Client,
    request: &Header,
    answer: &Result<Answer, Failure>,
) -> Result<(), Error> {
    let answer = match answer {
        Ok(answer) => answer,
        Err(failure) => return fail(client, request, refusal::code(failure).value()),
    };
    match answer {
        Answer::Done => send(client, request, Ok(&PasswordResponse::default())),
        Answer::Pending(code) => {
            let response = CreateResponse::default().with_code(Text(code.expose()));
            send(client, request, Ok(&response))
        }
        Answer::Claimed(code, session) => {
            let response = ClaimResponse::default()
                .with_recovery(Text(code.expose()))
                .with_session(Handle::new(*session));
            send(client, request, Ok(&response))
        }
        Answer::Session(session) => {
            let response = UnlockResponse::default().with_session(Handle::new(*session));
            send(client, request, Ok(&response))
        }
        Answer::Data(data) => {
            let response = GetResponse::default().with_data(Bytes(data.expose()));
            send(client, request, Ok(&response))
        }
        Answer::Sealed(sealed) => {
            let sealed = u32::try_from(*sealed).unwrap_or(u32::MAX);
            send(
                client,
                request,
                Ok(&SetResponse::default().with_sealed(sealed)),
            )
        }
        Answer::Disk(state) => send(
            client,
            request,
            Ok(&DiskResponse::default().with_state(*state)),
        ),
        Answer::Setup {
            recovery,
            secret,
            account,
        } => {
            let response = SetupResponse::default()
                .with_recovery(Text(recovery.expose()))
                .with_secret(Text(secret.expose()))
                .with_account(Text(account.expose()));
            send(client, request, Ok(&response))
        }
        Answer::Resealed(secret) => {
            let response = ResealResponse::default().with_secret(Text(secret.expose()));
            send(client, request, Ok(&response))
        }
        Answer::Renewed(code) => {
            let response = RenewRecoveryResponse::default().with_recovery(Text(code.expose()));
            send(client, request, Ok(&response))
        }
    }
}

fn fail(client: &impl Client, request: &Header, code: u32) -> Result<(), Error> {
    send::<u32>(client, request, Err(code))
}

/// Sends `result` as the answer to `request`, and wipes the message, which
/// may hold a code or an item's text.
fn send<'a, T: Wire<'a>>(
    client: &impl Client,
    request: &Header,
    result: Result<&T, u32>,
) -> Result<(), Error> {
    let mut message: Secret<[u8; MAX_MESSAGE]> = Secret::unfilled();
    let mut handles = [0; 1];
    let (bytes, level) = (message.expose_mut(), account::SINCE);
    let (len, count) =
        wire::answer(request, result, level, bytes, &mut handles).map_err(|_| Error::BadCall)?;
    let message = message.expose().get(..len).ok_or(Error::BadCall)?;
    client.answer(message, (count == 1).then_some(handles[0]))
}

#[cfg(test)]
mod tests;
