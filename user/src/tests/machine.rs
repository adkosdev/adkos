//! A kernel in memory, for what `users` asks of the machine it runs on.

use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::cell::{Cell, RefCell};

use adkos_gpt::installed::Mode;

use super::firmware;
use crate::account_desk::System;
use crate::own_key::Boot;
use crate::volume_desk::Machine;

type Failure = &'static str;

/// Numbers that go up by one each time.
pub fn next(counter: &Cell<u64>) -> u64 {
    let now = counter.get().checked_add(1).unwrap();
    counter.replace(now)
}

/// The kernel, on a clock that stands still unless it is moved.
#[derive(Debug)]
pub struct Kernel {
    pub now: Cell<u64>,
    pub enforced: Cell<Option<(u64, u64)>>,
    pub secure_boot: Cell<Option<u64>>,
    /// The mode it says the loader named.
    pub named: Cell<Option<Mode>>,
    /// The milliseconds the clock moves each time it is read.
    pub pace: Cell<u64>,
    /// The bytes of the staging partition.
    pub staging: RefCell<Vec<u8>>,
    /// The event log the firmware left.
    pub log: RefCell<Vec<u8>>,
    drawn: Cell<u64>,
    channels: Cell<u64>,
    pub said: RefCell<Vec<String>>,
    /// The time it was told, and when its clock was at what.
    pub time: Cell<Option<(u64, u64)>>,
}

impl Default for Kernel {
    fn default() -> Self {
        let hash = adkos_secure_boot::authenticode_sha256(&firmware::loader()).unwrap();
        Self {
            now: Cell::new(1_000_000),
            enforced: Cell::new(Some((3, 5))),
            secure_boot: Cell::new(Some(1)),
            named: Cell::new(Some(Mode::Strict)),
            pace: Cell::new(0),
            staging: RefCell::new(vec![0; 1 << 20]),
            log: RefCell::new(firmware::log_of(&hash)),
            drawn: Cell::new(0),
            channels: Cell::new(10),
            said: RefCell::default(),
            time: Cell::default(),
        }
    }
}

impl System for &Kernel {
    fn clock(&self) -> u64 {
        self.now
            .replace(self.now.get().saturating_add(self.pace.get()))
    }

    fn channel(&self) -> Option<(u64, u64)> {
        Some((next(&self.channels), next(&self.channels)))
    }

    fn limit(&self, _: u64, _: usize) {}

    fn release(&self, _: u64) {}

    fn say(&self, line: core::fmt::Arguments<'_>) {
        self.said.borrow_mut().push(line.to_string());
    }
}

impl Boot for &Kernel {
    fn secure_boot(&self) -> Option<u64> {
        self.secure_boot.get()
    }

    fn time(&self) -> Option<u64> {
        Some(20_270_601_120_000)
    }

    fn loader(&self) -> Result<Vec<u8>, Failure> {
        Ok(firmware::loader())
    }

    fn event_log(&self) -> Result<Vec<u8>, Failure> {
        Ok(self.log.borrow().clone())
    }

    fn sectors(&self) -> Option<u64> {
        let sectors = self.staging.borrow().len() / crate::block::SECTOR;
        u64::try_from(sectors).ok()
    }

    fn read(&self, sector: u64, data: &mut [u8]) -> bool {
        let staging = self.staging.borrow();
        data.copy_from_slice(&staging[firmware::at(sector)..][..data.len()]);
        true
    }

    fn write(&self, sector: u64, data: &[u8]) -> bool {
        let mut staging = self.staging.borrow_mut();
        staging[firmware::at(sector)..][..data.len()].copy_from_slice(data);
        true
    }

    fn flush(&self) -> bool {
        true
    }

    fn report(&self, text: &str) {
        self.said.borrow_mut().push(text.to_string());
    }
}

impl Machine for &Kernel {
    /// Bytes that differ each time and are the same in every run.
    fn entropy(&self, bytes: &mut [u8]) -> Result<(), Failure> {
        for chunk in bytes.chunks_mut(32) {
            let drawn = adkos_crypto::sha256(&next(&self.drawn).to_le_bytes());
            chunk.copy_from_slice(&drawn[..chunk.len()]);
        }
        Ok(())
    }

    fn enforced_release(&self) -> Option<(u64, u64)> {
        self.enforced.get()
    }

    fn named_mode(&self) -> Option<u64> {
        self.named.get().map(|mode| mode.value().into())
    }

    fn set_time(&self, nanoseconds: u64, at: u64) -> Result<(), Failure> {
        let told = (nanoseconds > 0).then_some((nanoseconds, at));
        self.time.set(Some(told.ok_or("bad time")?));
        Ok(())
    }
}
