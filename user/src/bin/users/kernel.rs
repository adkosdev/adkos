//! The kernel's clock, channels and log, for the accounts and their answers.
//!
//! Attack: none, calls the kernel, with no logic

#![forbid(unsafe_code)]

use adkos_user::account_answers::Client;
use adkos_user::account_desk::System;
use adkos_user::{Error, channel, clock, release, send};

use super::say;

pub(super) struct Kernel;

impl System for Kernel {
    fn clock(&self) -> u64 {
        clock()
    }

    fn channel(&self) -> Option<(u64, u64)> {
        channel().ok()
    }

    fn release(&self, handle: u64) {
        release(handle);
    }

    fn say(&self, line: core::fmt::Arguments<'_>) {
        say(line);
    }
}

/// The channel a request came on.
pub(super) struct Channel(pub(super) u64);

impl Client for Channel {
    fn answer(&self, message: &[u8], handle: Option<u64>) -> Result<(), Error> {
        send(self.0, message, handle).map(drop)
    }

    fn release(&self, handle: u64) {
        release(handle);
    }
}
