//! The kept boot log and the one way to add to it. A writer tries the lock a
//! bounded number of times and never waits for it forever: a fault or panic
//! report that arrives while its own CPU holds the lock, or while a CPU that
//! died holding it, would otherwise hang before printing anything. Bytes it
//! cannot add are counted, and the next writer that gets the lock, if any,
//! adds a line saying how many were lost. Once one writer has given up, the
//! next ones try only once until one gets in, so a lock that stays taken
//! costs the full wait once, not on every write. `log.rs` picks the lock and
//! the wait; the Loom crate (loom/) includes this same file with Loom's.
//!
//! Attack: `loom/src/log_tests.rs::a_writer_that_holds_the_log_is_not_stuck`,
//! `loom/src/log_tests.rs::racing_writers_keep_or_count_every_byte`,
//! `loom/src/log_tests.rs::a_lock_that_stays_taken_is_waited_for_once`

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

    /// Says how many bytes were lost, on a line of its own, even when the
    /// writer before stopped mid-line.
    fn note_lost(&mut self, missed: usize) {
        if self.bytes.last().is_some_and(|last| *last != b'\n') {
            self.push(b"\n");
        }
        self.push(b"adkos: boot log lost ");
        self.push_number(missed);
        self.push(b" bytes here\n");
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

/// Adds `bytes` to the log behind `log`, trying its lock `tries` times, or
/// once while bytes are already counted as lost; if it stays taken, adds
/// their length to `lost` instead. With no log kept, the count is never read.
pub fn record(log: &SpinLock<Option<Kept>>, lost: &AtomicUsize, bytes: &[u8], tries: usize) {
    let tries = if lost.load(Ordering::Relaxed) > 0 {
        1
    } else {
        tries
    };
    for _ in 0..tries {
        if let Some(mut held) = log.try_lock() {
            if let Some(kept) = held.as_mut() {
                let missed = lost.swap(0, Ordering::Relaxed);
                if missed > 0 {
                    kept.note_lost(missed);
                }
                kept.push(bytes);
            }
            return;
        }
        spin();
    }
    lost.fetch_add(bytes.len(), Ordering::Relaxed);
}
