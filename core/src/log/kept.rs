//! The kept boot log and the one way to add to it. A writer tries the lock a
//! bounded number of times and never waits for it forever: a fault or panic
//! report that arrives while its own CPU holds the lock, or while a CPU that
//! died holding it, would otherwise hang before printing anything. Bytes it
//! cannot add are counted, and the next writer that gets the lock first adds
//! a line saying how many were lost. `log.rs` picks the lock and the wait;
//! the Loom crate (loom/) includes this same file with Loom's.
//!
//! Attack: `loom/src/log_tests.rs::a_writer_that_holds_the_log_is_not_stuck`,
//! `loom/src/log_tests.rs::racing_writers_keep_or_count_every_byte`

use super::{AtomicUsize, Ordering, SpinLock, Vec, spin};

/// The bytes kept so far, never more than the capacity they started with,
/// so adding to them never allocates.
#[derive(Debug)]
pub struct Kept {
    bytes: Vec<u8>,
    limit: usize,
}

impl Kept {
    /// Keeps the log in `bytes`, up to the capacity it has.
    pub fn new(bytes: Vec<u8>) -> Self {
        let limit = bytes.capacity();
        Self { bytes, limit }
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Adds as much of `bytes` as there is room for.
    fn push(&mut self, bytes: &[u8]) {
        let room = self.limit.saturating_sub(self.bytes.len());
        self.bytes
            .extend_from_slice(bytes.get(..room).unwrap_or(bytes));
    }

    /// Adds `number` in decimal.
    fn push_number(&mut self, mut number: usize) {
        let mut digits = [0_u8; 20];
        let mut start = digits.len();
        while let Some(at) = start.checked_sub(1) {
            if let Some(digit) = digits.get_mut(at) {
                *digit = b'0'.saturating_add((number % 10) as u8);
            }
            start = at;
            number /= 10;
            if number == 0 {
                break;
            }
        }
        self.push(digits.get(start..).unwrap_or_default());
    }
}

/// Adds `bytes` to the log behind `log`, trying its lock `tries` times; if
/// it stays taken, adds their length to `lost` instead.
pub fn record(log: &SpinLock<Option<Kept>>, lost: &AtomicUsize, bytes: &[u8], tries: usize) {
    for _ in 0..tries {
        if let Some(mut held) = log.try_lock() {
            if let Some(kept) = held.as_mut() {
                let missed = lost.swap(0, Ordering::Relaxed);
                if missed > 0 {
                    kept.push(b"adkos: boot log lost ");
                    kept.push_number(missed);
                    kept.push(b" bytes here\n");
                }
                kept.push(bytes);
            }
            return;
        }
        spin();
    }
    lost.fetch_add(bytes.len(), Ordering::Relaxed);
}
