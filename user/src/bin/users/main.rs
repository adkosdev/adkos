//! Attack: none, joins the libraries to what the kernel granted, with no logic

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use adkos_protocols::account;
use adkos_user::protocol::{self, patience};
use adkos_user::storage::Storage;
use adkos_user::then_wiped;
use adkos_user::tpm::{self, Tpm};
use adkos_user::tpm_chip::TpmChip;
use adkos_user::volume_desk::VolumeDesk;

use files::Files;
use kernel::Kernel;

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

fn main(argument: u64) -> u64 {
    let tpm = if argument == 0 {
        Ok(None)
    } else {
        Tpm::open(argument, TPM_HANDLES)
            .map(|device| Some(TpmChip::new(device, Kernel, tpm::may_be_a_chip(argument))))
    };
    let mut service = VolumeDesk::new(Storage(Files(FILES)), Kernel);
    then_wiped(|| protocol::within(patience::VOLUME, || service.begin(tpm)));
    protocol::limit(SHELL, account::MESSAGE_HANDLES);
    service.serve(&Kernel, SHELL);
    0
}
