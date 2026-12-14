//! A process cannot flood the kernel's console and log with audit lines:
//! each process writes at most `MAX_AUDIT_LINES` at once, regains one every
//! `AUDIT_REFILL` milliseconds, and the lines it loses are counted.

use super::*;

fn bad_send(system: &mut System, user: &mut User, id: u32) -> u64 {
    call(
        system,
        user,
        id,
        call::SEND,
        [u64::from(u32::MAX), 0x2000, 1, NO_HANDLE],
    )
}

#[test]
fn ten_times_the_audit_burst_writes_only_the_burst() {
    let (mut system, mut user) = system();
    for _ in 0..MAX_AUDIT_LINES * 10 {
        assert_eq!(bad_send(&mut system, &mut user, A), Error::BadHandle.code());
    }
    assert_eq!(user.audit.len() as u64, MAX_AUDIT_LINES);
}

#[test]
fn a_flooding_process_leaves_another_its_audit_lines() {
    let (mut system, mut user) = connected();
    for _ in 0..1_000_000 {
        bad_send(&mut system, &mut user, A);
    }
    bad_send(&mut system, &mut user, B);
    assert_eq!(user.audit.len() as u64, MAX_AUDIT_LINES + 1);
    assert!(
        user.audit
            .last()
            .unwrap()
            .starts_with("process 8 used bad handle")
    );
}

#[test]
fn lost_audit_lines_are_counted_once_the_budget_refills() {
    let (mut system, mut user) = system();
    for _ in 0..MAX_AUDIT_LINES + 5 {
        bad_send(&mut system, &mut user, A);
    }
    user.now = user.now.saturating_add(AUDIT_REFILL);
    bad_send(&mut system, &mut user, A);
    let written = &user.audit[usize::try_from(MAX_AUDIT_LINES).unwrap()..];
    assert_eq!(written[0], "process 7 lost 5 audit lines");
    assert!(written[1].starts_with("process 7 used bad handle"));
    assert_eq!(written.len(), 2);
}

#[test]
fn lines_lost_between_refills_do_not_delay_the_next_line() {
    let (mut system, mut user) = system();
    // The clock then reads a whole refill, so the burst starts the budget's time.
    user.now = AUDIT_REFILL - 90;
    for _ in 0..MAX_AUDIT_LINES {
        bad_send(&mut system, &mut user, A);
    }
    user.now = user.now.saturating_add(AUDIT_REFILL / 2);
    bad_send(&mut system, &mut user, A);
    assert_eq!(user.audit.len() as u64, MAX_AUDIT_LINES);
    user.now = user.now.saturating_add(AUDIT_REFILL / 2);
    bad_send(&mut system, &mut user, A);
    assert_eq!(user.audit.len() as u64, MAX_AUDIT_LINES + 2);
}

#[test]
fn an_absurd_clock_never_overflows_the_budget() {
    let (mut system, mut user) = system();
    for now in [0, u64::MAX, 0, u64::MAX / 2, u64::MAX] {
        user.now = now;
        for _ in 0..MAX_AUDIT_LINES * 10 {
            bad_send(&mut system, &mut user, A);
        }
    }
    assert!(user.audit.len() as u64 <= MAX_AUDIT_LINES * 10);
}

#[test]
fn handles_expiring_in_a_loop_write_only_the_burst() {
    let (mut system, mut user) = system();
    let all = Rights::ALL.0;
    for _ in 0..MAX_AUDIT_LINES * 10 {
        let expires = user.now.saturating_add(1);
        let lent = call(
            &mut system,
            &mut user,
            A,
            call::DUPLICATE,
            [0, all, expires, 0],
        );
        assert_eq!(lent, 1);
        user.now = expires;
        assert_eq!(
            call(&mut system, &mut user, A, call::VERSION, [0; 4]),
            VERSION
        );
    }
    assert!(user.audit.len() as u64 <= MAX_AUDIT_LINES * 2);
}

#[test]
fn relaunched_children_share_their_launchers_audit_budget() {
    let (mut system, mut user, launcher) = launcher();
    for _ in 0..10 {
        spawn(&mut system, &mut user, launcher, (0x2000, 5));
        let child = FIRST_LAUNCHED;
        for _ in 0..MAX_AUDIT_LINES * 2 {
            bad_send(&mut system, &mut user, child);
        }
        system.finish(child, crate::UserRun::default());
    }
    assert!(user.audit.len() as u64 <= MAX_AUDIT_LINES * 2);
}
