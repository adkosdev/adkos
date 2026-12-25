//! Attack: pending AUD-2, the message loop moved to a library with host tests

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;

use adkos_user::account_answers::answer_message;
use adkos_user::tpm::{self, Tpm};
use adkos_user::tpm_chip::TpmChip;
use adkos_user::volume_desk::VolumeDesk;
use adkos_user::{FOREVER, MAX_MESSAGE, protocol, release, then_wiped, wait_any};
use adkos_vault::COST;
use zeroize::Zeroize;

use files::Files;
use kernel::{Channel, Kernel};

mod files;
mod kernel;

adkos_user::entry!(main);

const SHELL: u64 = 1;
const FILES: u64 = 2;

/// The TPM's register page, granted after the channels.
const TPM: u64 = 3;
/// The pages of a CRB TPM's command and response buffers, granted with the
/// TPM after the staging partition.
const TPM_HANDLES: tpm::Handles = tpm::Handles {
    registers: TPM,
    command: 8,
    response: 9,
};

type Service = VolumeDesk<Files, Kernel, TpmChip<Tpm, Kernel>>;

fn main(argument: u64) -> u64 {
    let tpm = if argument == 0 {
        Ok(None)
    } else {
        Tpm::open(argument, TPM_HANDLES)
            .map(|device| Some(TpmChip::new(device, Kernel, tpm::may_be_a_chip(argument))))
    };
    let mut service = VolumeDesk::new(Files(FILES), Kernel, COST);
    then_wiped(|| service.begin(tpm));
    serve(&mut service)
}

/// Serves the shell's channel and every open session until the shell's
/// channel fails. A session whose peer closed it ends, which locks its account.
/// The buffer is wiped after each message, which may carry a password or
/// an item's text, and so is the stack that answering it used, where keys
/// were moved and hashed.
fn serve(service: &mut Service) -> u64 {
    let mut buffer = [0; MAX_MESSAGE];
    let mut shell = protocol::Session::default();
    loop {
        let sessions = service.desk.sessions();
        let mut channels = Vec::with_capacity(sessions.len().saturating_add(1));
        channels.push(SHELL);
        channels.extend(sessions.iter().map(|session| session.channel));
        let Ok(ready) = wait_any(&channels, FOREVER) else {
            return 0;
        };
        let Some(index) = ready.checked_sub(1) else {
            let served = then_wiped(|| serve_one(service, SHELL, &mut shell, None, &mut buffer));
            buffer.zeroize();
            if served.is_err() {
                return 0;
            }
            continue;
        };
        let Some(session) = service.desk.sessions().get(index) else {
            continue;
        };
        let (channel, name, mut wire) = (session.channel, session.name.clone(), session.wire);
        let served =
            then_wiped(|| serve_one(service, channel, &mut wire, Some(&name), &mut buffer));
        buffer.zeroize();
        if served.is_err() {
            service.desk.end_session(channel);
        } else {
            service.desk.agree(channel, wire);
        }
    }
}

/// Answers one message on `channel`: the shell's when `account` is `None`, or
/// the session of that account; an error means the channel failed.
fn serve_one(
    service: &mut Service,
    channel: u64,
    wire: &mut protocol::Session,
    account: Option<&str>,
    buffer: &mut [u8; MAX_MESSAGE],
) -> Result<(), adkos_user::Error> {
    let (header, body, handle) = protocol::wait_message(channel, buffer)?;
    if let Some(handle) = handle {
        release(handle);
    }
    answer_message(
        &Channel(channel),
        wire,
        (&header, body),
        |request| match account {
            None => service.handle(request),
            Some(name) => service.handle_session(name, request),
        },
    )
}
