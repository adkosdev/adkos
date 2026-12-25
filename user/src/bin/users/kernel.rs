//! The kernel's clock, channels and log, for the accounts.
//!
//! Attack: none, calls the kernel, with no logic

#![forbid(unsafe_code)]

use adkos_user::account_desk::System;
use adkos_user::{channel, clock, release};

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
