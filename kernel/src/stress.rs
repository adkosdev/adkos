//! The stress check: programs that make system calls in a loop, at boot and
//! in each round of the long test.
//!
//! Attack: none, runs the kernel's own test programs

use alloc::vec::Vec;

use crate::{Expected, Platform, UserCheckError, images, run_user, shares};

/// More processes than a four-CPU machine has CPUs, so that they migrate.
pub(crate) const STRESS: &[(u32, &str, u64, Expected)] = &[
    (20, "stress", 20, Expected::Exit),
    (21, "stress", 21, Expected::Exit),
    (22, "stress", 22, Expected::Exit),
    (23, "stress", 23, Expected::Exit),
    (24, "stress", 24, Expected::Exit),
    (25, "stress", 25, Expected::Exit),
];
/// Set in the argument of `stress`, above its seed, to have it first take all
/// the memory it may have and give it back.
pub(crate) const GREEDY: u64 = 1 << 32;

/// Runs the `stress` processes, which make system calls in a loop and check
/// their own state while the timer preempts them and moves them between CPUs,
/// and first, when `greedy`, take all the memory they may have.
pub(crate) fn check(
    platform: &mut impl Platform,
    initrd: &'static [u8],
    timeout: u64,
    greedy: bool,
) -> Result<usize, UserCheckError> {
    let images = images(initrd, STRESS)?;
    let ids: Vec<u32> = STRESS.iter().map(|&(id, ..)| id).collect();
    let free = platform.free_frames();
    platform.system(&mut |system| {
        for &id in &ids {
            shares::create(system, free, &ids, id);
            system.watch(id);
        }
    });
    let greed = if greedy { GREEDY } else { 0 };
    let processes: Vec<_> = STRESS
        .iter()
        .map(|&(id, name, seed, expected)| (id, name, seed.saturating_add(greed), expected))
        .collect();
    run_user(platform, &processes, images, timeout).map(|runs| runs.len())
}
