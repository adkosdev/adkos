//! How the `users` service answers a message: the request in it, the wire form
//! of each answer, and what becomes of an answer that nobody receives.
//!
//! Attack: `mutants user/src/account_answers.rs`, `fuzz serve_account`

use alloc::string::String;
use alloc::vec::Vec;

use adkos_crypto::Secret;
use adkos_protocols::account::Request;
use adkos_wire::control::{Accepted, Session};
use adkos_wire::{self as wire, Bytes, Handle, Header, Kind, List, Text, Wire, status};

use crate::account::{
    self, ClaimResponse, ConfirmResponse, CreateResponse, DiskResponse, GetResponse, ListResponse,
    NewDiskCodeResponse, PasswordResponse, RenewRecoveryResponse, ResealResponse, SetResponse,
    SetupResponse, StartResponse, UnlockResponse,
};
use crate::client::{self, Asked, Client};
use crate::{Error, refusal};

type Failure = &'static str;

/// What a request answers when it succeeds. Recovery codes, disk secrets
/// and item data leave memory wiped once the answer is sent.
#[expect(
    missing_debug_implementations,
    reason = "it holds secrets, which are never printed"
)]
pub enum Answer {
    Done,
    /// The disk is open; whether only to be read.
    Opened {
        only_read: bool,
    },
    Pending(Secret<String>),
    Claimed(Secret<String>, u64),
    Session(u64),
    Data(Secret<Vec<u8>>),
    Sealed(u64),
    /// The state of the disk, and the keyboard layout it records.
    Disk {
        state: account::Disk,
        keyboard: u16,
    },
    /// The name and the state of each account, and whether more follow.
    Accounts(Vec<(String, account::State)>, bool),
    Setup {
        recovery: Secret<String>,
        secret: Secret<String>,
    },
    Confirmed(Secret<String>),
    Resealed(Secret<String>),
    Renewed(Secret<String>),
    DiskCode(Secret<String>),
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
    let levels = account::speaks::<{ account::SINCE }>();
    let level = match session.accept(header.method, body, levels) {
        Accepted::Serve(level) => level,
        Accepted::Hello(_) if header.transaction == 0 => return Ok(()),
        Accepted::Hello(agreed) => {
            return send(client, (header, 0), agreed.as_ref().map_err(|code| *code));
        }
    };
    let answer = match Request::decode(header, body, &[], level) {
        Ok(request) => serve(&request),
        Err(_) if header.transaction == 0 => return Ok(()),
        Err(wire::Error::Method) => return fail(client, (header, level), status::UNKNOWN_METHOD),
        Err(_) => return fail(client, (header, level), status::BAD_MESSAGE),
    };
    let sent = if header.transaction == 0 {
        Ok(false)
    } else {
        reply(client, (header, level), &answer).map(|()| true)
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
    request: Asked<'_>,
    answer: &Result<Answer, Failure>,
) -> Result<(), Error> {
    let answer = match answer {
        Ok(answer) => answer,
        Err(failure) => return fail(client, request, refusal::code(failure).value()),
    };
    match answer {
        Answer::Done => send(client, request, Ok(&PasswordResponse::default())),
        Answer::Opened { only_read } => {
            let response = StartResponse::default().with_only_read(*only_read);
            send(client, request, Ok(&response))
        }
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
        Answer::Disk { state, keyboard } => send(
            client,
            request,
            Ok(&DiskResponse::default()
                .with_state(*state)
                .with_keyboard(*keyboard)),
        ),
        Answer::Accounts(accounts, more) => {
            let mut listed = List::default();
            for (name, state) in accounts {
                let account = account::Account::default()
                    .with_name(Text(name))
                    .with_state(*state);
                listed.push(account).map_err(|_| Error::BadCall)?;
            }
            let response = ListResponse::default()
                .with_accounts(listed)
                .with_more(*more);
            send(client, request, Ok(&response))
        }
        Answer::Setup { recovery, secret } => {
            let response = SetupResponse::default()
                .with_recovery(Text(recovery.expose()))
                .with_secret(Text(secret.expose()));
            send(client, request, Ok(&response))
        }
        Answer::Confirmed(code) => {
            let response = ConfirmResponse::default().with_account(Text(code.expose()));
            send(client, request, Ok(&response))
        }
        Answer::DiskCode(code) => {
            let response = NewDiskCodeResponse::default().with_recovery(Text(code.expose()));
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

fn fail(client: &impl Client, request: Asked<'_>, code: u32) -> Result<(), Error> {
    send::<u32>(client, request, Err(code))
}

fn send<'a, T: Wire<'a>>(
    client: &impl Client,
    (request, level): Asked<'_>,
    result: Result<&T, u32>,
) -> Result<(), Error> {
    client::answer(client, request, result, level)
}

#[cfg(test)]
mod tests;
