//! The interrupt of a device, as its driver waits for it.
//!
//! Attack: none, passes on what the kernel answers; every scenario that uses
//! a disk or a network card runs it

use alloc::vec::Vec;
use core::cell::Cell;

use adkos_abi::call;

use super::{Error, checked, clock, wait_any, yield_now};

/// An interrupt line. The kernel gives an interrupt once and no other of the
/// line until its driver confirms it, which the next wait does: a driver
/// waits, serves its device and waits again.
#[derive(Debug)]
pub struct Line {
    handle: u64,
    /// Whether the last wait gave an interrupt, not confirmed yet.
    serving: Cell<bool>,
}

impl Line {
    #[must_use]
    pub const fn new(handle: u64) -> Self {
        Self {
            handle,
            serving: Cell::new(false),
        }
    }

    /// Says that the device was served, and waits until `deadline` for
    /// another interrupt or for one of the `others`.
    pub fn wait(&self, others: &[u64], deadline: u64) -> Result<(), Error> {
        if self.serving.replace(false) {
            confirm(self.handle)?;
        }
        let first = if others.is_empty() {
            wait_any(&[self.handle], deadline)?
        } else {
            let mut handles = Vec::from([self.handle]);
            handles.extend_from_slice(others);
            wait_any(&handles, deadline)?
        };
        self.serving.set(first == 0);
        Ok(())
    }
}

/// Says that the interrupt a wait gave for `line` was served, so that the
/// next can be given. [`Line`] does it by itself.
pub fn confirm(line: u64) -> Result<(), Error> {
    checked(call::CONFIRM, [line, 0, 0, 0]).map(drop)
}

/// Waits at most `milliseconds` for `line`, or without one lets others run.
/// It may end early, which only makes a driver look at its device sooner.
pub fn pause(line: Option<&Line>, milliseconds: u64) {
    match line {
        Some(line) => {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "a wait that ends early only makes the caller look at its device sooner"
            )]
            let _ = line.wait(&[], clock().saturating_add(milliseconds));
        }
        None => yield_now(),
    }
}
