//! The wake check: how late a program that sleeps wakes while programs that
//! make system calls in a loop keep every CPU busy, which test mode reports.
//!
//! Attack: none, runs the kernel's own test programs

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::ops::Range;

use crate::{Expected, Hardware, Platform, UserCheckError, images, process, run_user, shares};

/// The program that sleeps and wakes, which says how late it was.
const SLEEPER: u32 = 20;
/// The programs that keep the CPUs busy: [`EACH`] for each CPU, as far as the
/// ids go, so that some are always ready and the one that sleeps has to wait
/// for its turn when it wakes.
const LOAD: Range<u32> = 21..process::FIRST_LAUNCHED;
const EACH: u32 = 2;
/// Set in the argument of `stress`, above the milliseconds it runs for, in
/// the program that sleeps.
const SLEEPS: u64 = 1 << 33;
/// Where the milliseconds start in that argument.
const MILLISECONDS: u32 = 40;
/// How much longer the load runs, so that it is still there at the last
/// wake.
const LONGER: u64 = 1000;

/// How long the check runs in a `selftest` boot, in seconds, and in one with
/// the long test, as long as the goal for the slowest wake asks.
const SECONDS: u64 = 3;
const LONG_SECONDS: u64 = 60;

/// Has a program sleep and wake over and over, while others keep the
/// online CPUs busy, and returns what the check's line says. The programs get
/// `timeout` ticks besides the time they run.
pub(crate) fn check(
    platform: &mut impl Platform,
    initrd: &'static [u8],
    hardware: &Hardware,
    timeout: u64,
    long: bool,
) -> Result<String, UserCheckError> {
    let seconds = if long { LONG_SECONDS } else { SECONDS };
    let run = |milliseconds: u64| milliseconds << MILLISECONDS;
    let milliseconds = seconds.saturating_mul(1000);
    let sleeper = (
        SLEEPER,
        "stress",
        SLEEPS.saturating_add(run(milliseconds)),
        Expected::Exit,
    );
    let busy = run(milliseconds.saturating_add(LONGER));
    let load = LOAD
        .zip(0..hardware.online.saturating_mul(EACH))
        .map(|(id, _)| (id, "stress", busy.saturating_add(id.into()), Expected::Exit));
    let processes: Vec<_> = load.chain([sleeper]).collect();
    let images = images(initrd, &processes)?;
    let ids: Vec<u32> = processes.iter().map(|&(id, ..)| id).collect();
    let free = platform.free_frames();
    platform.system(&mut |system| {
        for &id in &ids {
            shares::create(system, free, &ids, id);
            system.watch(id);
        }
        system.grant(SLEEPER, process::Object::Console, process::Rights::WRITE);
    });
    let timeout = timeout.saturating_add(seconds.saturating_mul(hardware.timer_hz.into()));
    let runs = run_user(platform, &processes, images, timeout)?;
    Ok(format!("processes={} seconds={seconds}", runs.len()))
}
