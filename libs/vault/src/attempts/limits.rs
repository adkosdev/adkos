//! The wait after wrong passwords at its limit, [`MAX_DELAY`], and with
//! failure counts, clocks and names far past it
//! ([docs/limits.md](../../../../docs/limits.md#secrets-and-users)).

extern crate std;

use std::format;

use super::{Attempts, FREE, KEPT, MAX_DELAY, delay};

#[test]
fn the_wait_stops_at_max_delay_whatever_the_count() {
    let first_at_limit = (FREE..=u32::MAX)
        .find(|&failures| delay(failures) == MAX_DELAY)
        .unwrap();
    assert!(delay(first_at_limit - 1) < MAX_DELAY);
    for failures in [first_at_limit, 10 * first_at_limit, 1_000_000, u32::MAX] {
        assert_eq!(delay(failures), MAX_DELAY, "{failures}");
    }
}

#[test]
fn a_clock_near_its_end_waits_without_overflowing() {
    let mut attempts = Attempts::new(0);
    for now in [u64::MAX - MAX_DELAY, u64::MAX - 1] {
        attempts.failed("ana", now);
        assert!(attempts.waiting("ana", u32::MAX, now), "{now}");
    }
}

#[test]
fn a_million_failures_keep_only_kept_names_and_no_wait_ends_early() {
    let rounds: u64 = if cfg!(miri) { 10_000 } else { 1_000_000 };
    let mut attempts = Attempts::new(0);
    attempts.failed("ana", rounds);
    for round in 0..rounds {
        attempts.failed(&format!("n{round}"), rounds + round);
    }
    assert_eq!(attempts.last.len(), KEPT);
    let newest_dropped = rounds + rounds - 1 - KEPT as u64;
    for name in ["ana", "never-seen"] {
        assert!(attempts.waiting(name, u32::MAX, newest_dropped + MAX_DELAY - 1));
        assert!(!attempts.waiting(name, u32::MAX, newest_dropped + MAX_DELAY));
    }
}
