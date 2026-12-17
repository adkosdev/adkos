//! Attack: `mutants libs/keys/src/verdict.rs`

//! Checks hardened against a glitch: a voltage or clock fault that skips
//! a branch or flips a bit. Once a check has answered, its answer becomes a
//! value with many bits set, built by two branches and compared twice,
//! rather than a boolean, so a skipped branch or a flipped bit gives a value
//! that is not acceptance; a tally of every verdict, checked again at the
//! end, catches a check skipped whole. A fault before the answer, inside
//! the check itself or on the boolean it gives, is not covered (`black_box`
//! only keeps the compiler from merging the branches, as far as it can).

use core::hint::black_box;
use core::sync::atomic::{AtomicU64, Ordering};

const FIRST: u64 = 0x9e37_79b9_7f4a_7c15;
pub(crate) const SECOND: u64 = 0x6a09_e667_f3bc_c909;
const ACCEPTED: u64 = FIRST ^ SECOND;

/// What a check found: accepted only when both branches took the answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub struct Verdict(pub(crate) u64);

impl Verdict {
    /// The verdict of a check that answered `passed`.
    pub fn of(passed: bool) -> Self {
        let first = if black_box(passed) { FIRST } else { 0 };
        let second = if black_box(passed) { SECOND } else { 0 };
        Self(black_box(first) ^ black_box(second))
    }

    #[must_use]
    pub fn accepted(self) -> bool {
        black_box(self.0) == ACCEPTED && black_box(self.0) ^ SECOND == FIRST
    }
}

/// The verdicts a boot depends on, summed, so that the end of the checks
/// can tell that each of them ran and accepted. It is a `static` of the
/// loader, so the checks deep in its paths add to it without passing it on.
#[derive(Debug, Default)]
pub struct Tally {
    sum: AtomicU64,
    count: AtomicU64,
}

impl Tally {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            sum: AtomicU64::new(0),
            count: AtomicU64::new(0),
        }
    }

    pub fn add(&self, verdict: Verdict) {
        self.sum.fetch_add(black_box(verdict.0), Ordering::Relaxed);
        self.count.fetch_add(1, Ordering::Relaxed);
    }

    /// Whether exactly `expected` verdicts were added and every one
    /// accepted.
    #[must_use]
    pub fn all_accepted(&self, expected: u64) -> bool {
        black_box(self.count.load(Ordering::Relaxed)) == expected
            && black_box(self.sum.load(Ordering::Relaxed)) == ACCEPTED.wrapping_mul(expected)
    }
}
