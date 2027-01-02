//! A wait for a device counts its time with `adkos::Patience`, never
//! by comparing the clock with a deadline. When the machine stands still
//! for a while, as when its host runs other work, the clock jumps: a wait
//! that compares it with a deadline gives up at once, often before the
//! device had the chance to post the answer it already holds, and a driver
//! that gave up stops serving its device. `Patience` counts at most one
//! step for such a jump. Every comparison of `clock()` in production code
//! is listed below with why it is not such a wait; a new one fails until it
//! is listed, and an entry whose line is gone fails too. Not seen: a clock
//! reading first kept in a variable, an elapsed time
//! (`clock().saturating_sub(..)`), a comparison rustfmt splits over two
//! lines, and the test mode's stray-DMA wait in `user/src/driver.rs`, which
//! reads `device.now()` and looks once more after its deadline.

use crate::listed::{self, Listed};

/// The comparisons of the clock allowed: the file, a part of the line, and
/// why it is not a wait for a device.
const ALLOWED: &[Listed] = &[
    (
        "user/src/bin/hello.rs",
        "clock() >= began,",
        "checks that the clock does not run backwards",
    ),
    (
        "user/src/bin/hello.rs",
        "clock() >= start.saturating_add(SLEPT)",
        "checks that a sleep lasted at least its time",
    ),
    (
        "user/src/bin/hello.rs",
        "let in_time = clock() < until;",
        "checks a lend before its own expiry, which the kernel counts on the same clock",
    ),
    (
        "user/src/bin/hello.rs",
        "while clock() < end {",
        "keeps a CPU busy for a while in a test program; a jump of the clock only shortens it",
    ),
    (
        "user/src/bin/hello.rs",
        "slept() && clock() < start.saturating_add(TOO_LATE)",
        "checks that a sleep did not end late",
    ),
    (
        "user/src/bin/net.rs",
        "clock() >= wait.deadline",
        "a client's own deadline for a socket call, which a jump of the clock did pass",
    ),
    (
        "user/src/bin/selftest.rs",
        "|| clock() >= until",
        "stops waiting for the boot log to go quiet; it returns the log either way",
    ),
    (
        "user/src/bin/virtio-net.rs",
        "&& clock() < self.stopped",
        "makes the card seem stopped for a scenario; it waits for no device",
    ),
    (
        "user/src/bin/xhci.rs",
        "|| clock() >= self.retries_end",
        "stops trying failed devices again; each attempt's own waits count their steps",
    ),
    (
        "core/src/user.rs",
        "|| (expiry != u64::MAX && crate::clock() >= expiry)",
        "the expiry of a lend, a moment on the clock",
    ),
    (
        "libs/vault/src/account.rs",
        "clock() < self.last.saturating_add(attempts::delay(self.failures))",
        "the wait after wrong disk secrets, which a person sits out",
    ),
    (
        "kernel/src/process/ipc.rs",
        "call.user.clock() >= deadline",
        "a caller's own deadline for a blocking call",
    ),
];

/// Whether `line` compares the clock with something.
fn compares_the_clock(line: &str) -> bool {
    [
        "clock() <",
        "clock() >",
        "< clock()",
        "> clock()",
        "<= clock()",
        ">= clock()",
    ]
    .iter()
    .any(|form| line.contains(form))
}

#[test]
fn every_wait_for_a_device_counts_its_own_steps() {
    listed::check(
        ALLOWED,
        &[],
        compares_the_clock,
        "these lines compare the clock: wait for a device with adkos::Patience, or list the line \
         in xtask/src/deadlines.rs with why it is no such wait",
    );
}

#[test]
fn finds_every_comparison_of_the_clock() {
    assert!(compares_the_clock("while clock() < limit {"));
    assert!(compares_the_clock("&& clock() < limit"));
    assert!(compares_the_clock("if clock() >= limit {"));
    assert!(compares_the_clock("while limit > clock() {"));
    assert!(compares_the_clock("if limit <= clock() {"));
    assert!(compares_the_clock("while limit >= clock() {"));
    assert!(!compares_the_clock("let now = clock();"));
    assert!(!compares_the_clock("if patience.ran_out() {"));
}
