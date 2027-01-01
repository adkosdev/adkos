//! No boot waits a fixed time: a step goes on as soon as what it waits for
//! happens, and a time only limits how long it waits. A pause that nothing
//! ends sooner makes every machine pay for the slowest one, and hides in the
//! boot until someone measures it. Every such pause in production code is
//! listed below with why nothing tells its end; a new one fails until it is
//! listed, and an entry whose line is gone fails too. `sleep(1)` is the step
//! of a loop that looks again, and the programs in [`TEST_PROGRAMS`] run only
//! in test mode or the boot scenarios. Not seen: a pause counted in a loop of its
//! own, and a `wait_any` whose list of handles is empty when it runs, as in
//! `xhci` without an interrupt.

use crate::listed::{self, Listed};

/// The programs that only test mode or the boot scenarios start, and what
/// only they use.
const TEST_PROGRAMS: &[&str] = &[
    "user/src/bin/crowd.rs",
    "user/src/bin/echo.rs",
    "user/src/bin/selftest.rs",
    "user/src/bin/stress.rs",
    "user/src/handles.rs",
];

/// The pauses allowed: the file, a part of the line, and why nothing ends the
/// pause sooner.
const ALLOWED: &[Listed] = &[
    (
        "boot/src/clock.rs",
        "firmware.stall(WAIT_MICROSECONDS)",
        "measures the counter against the pause itself, only when no other timer gives the rate",
    ),
    (
        "boot/src/main.rs",
        "firmware.stall(ERROR_MICROSECONDS)",
        "leaves an error on the screen for a person to read, and then the boot has failed",
    ),
    (
        "core/src/arch/x86_64/smp.rs",
        "wait(INIT_TICKS, || false)",
        "a processor does not say when INIT is done, and Intel asks for 10 ms; one pause serves all",
    ),
    (
        "kernel/src/lib.rs",
        "sleep(platform, SLEEP_MS)",
        "a check of the clock, only in test mode and the boot scenarios",
    ),
    (
        "user/src/bin/ahci.rs",
        "sleep(SETTLE)",
        "a port without a disk never says so (Known debt, `a-reset-sata-controller-waits-a-second`)",
    ),
    (
        "libs/adkos/src/lib.rs",
        "wait_any(&[], clock().saturating_add(milliseconds))",
        "`sleep` itself, whose callers this test lists",
    ),
    (
        "user/src/bin/xhci.rs",
        "sleep(SETTLE_MS)",
        "a root port without a device never says so",
    ),
    (
        "user/src/bin/xhci.rs",
        "sleep(ADDRESSED_MS)",
        "a device does not say when it answers at its new address; USB 2.0 gives it 2 ms",
    ),
    (
        "user/src/bin/xhci.rs",
        "sleep(attempt.recovery_ms)",
        "a device does not say when it recovered from its reset; USB gives it 10 ms, and each new try gives it longer",
    ),
    (
        "user/src/bin/xhci.rs",
        "sleep(attempt.recovery_ms)",
        "the same for a device behind a hub",
    ),
    (
        "user/src/bin/xhci.rs",
        "sleep(u64::from(power).saturating_mul(2).saturating_add(20))",
        "a hub says how long the power of its ports takes, and not when it is on",
    ),
    (
        "user/src/bin/xhci.rs",
        "sleep(PAUSE)",
        "the pause between two questions about a port that resets, which end when it has",
    ),
    (
        "user/src/bin/hello.rs",
        "sleep(SLEPT)",
        "every boot checks that a sleep lasts its time",
    ),
    (
        "user/src/bin/hello.rs",
        "sleep(PAST_BRIEF)",
        "every boot checks that a lent handle is gone after its moment",
    ),
    (
        "user/src/bin/hello.rs",
        "sleep(PAST_BRIEF_MAPPING)",
        "the same for memory mapped through a lent handle",
    ),
    (
        "user/src/tpm.rs",
        "sleep(RETRY_PAUSE)",
        "a TPM that asks for a retry does not say when; the pause is between tries",
    ),
];

/// Whether `line` pauses for a time that nothing ends sooner.
fn pauses(line: &str) -> bool {
    let called_with = |call: &str, quick: &str| {
        let mut calls = line.split(call).skip(1);
        calls.any(|argument| !argument.starts_with(quick))
    };
    (called_with("sleep(", "1)") && !line.contains("fn sleep("))
        || called_with("wait_any(&[], ", "0)")
        || line.contains(".stall(")
        || line.contains("|| false)")
}

#[test]
fn every_pause_that_nothing_ends_sooner_is_listed() {
    listed::check(
        ALLOWED,
        TEST_PROGRAMS,
        pauses,
        "these lines pause for a fixed time: wait for what they wait for, with a longest time, or \
         list the line in xtask/src/waits.rs with why nothing tells its end",
    );
}

#[test]
fn finds_every_pause() {
    assert!(pauses("sleep(SETTLE);"));
    assert!(pauses("None => adkos::sleep(10),"));
    assert!(pauses("if busy { sleep(1) } else { sleep(20) }"));
    assert!(pauses("if !firmware.stall(WAIT) {"));
    assert!(pauses("wait(INIT_TICKS, || false);"));
    assert!(!pauses("Err(Error::WouldBlock) => sleep(1),"));
    assert!(!pauses("pub fn sleep(milliseconds: u64) {"));
    assert!(pauses("let _ = wait_any(&[], deadline(20));"));
    assert!(!pauses("wait_any(&[], 0) == Err(Error::TimedOut),"));
    assert!(!pauses("wait(None, LIMIT, || ready())?;"));
}
