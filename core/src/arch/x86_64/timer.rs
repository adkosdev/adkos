//! The clocks of [`Timer`]: the time stamp counter, the clock built on it,
//! and the local APIC timer's ticks and the CPU time they count.
//!
//! Attack: none, reads the CPU's counter and the layer's tick counts

use super::{Arch, apic, clock, usage};
use crate::arch::Timer;

impl Timer for Arch {
    /// The time stamp counter, read with `RDTSC`.
    fn timestamp() -> u64 {
        super::timestamp()
    }

    fn milliseconds() -> Option<u64> {
        clock::milliseconds()
    }

    fn milliseconds_between(start: u64, end: u64) -> Option<u64> {
        clock::milliseconds_between(start, end)
    }

    fn ticks() -> u64 {
        apic::ticks()
    }

    fn ticking_cpus() -> u64 {
        apic::ticking_cpus()
    }

    fn rest(milliseconds: u64) {
        apic::rest(milliseconds);
    }

    fn tick_again() {
        apic::tick_again();
    }

    fn count_busy() {
        usage::tick(false);
    }

    fn usage() -> (u64, u64) {
        usage::usage()
    }
}
