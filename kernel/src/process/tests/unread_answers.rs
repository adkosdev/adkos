//! Messages nobody reads: a program that leaves its answers on many channels
//! takes the depth of the queues of the service that answers, never its last
//! messages, so the service still reaches the disk and its other clients.

use super::*;
use adkos_abi::SERVICE_MESSAGES;

const SERVICE: u32 = 9;
/// The messages it may send; Miri is too slow for all those of a real one.
const MESSAGES: usize = if cfg!(miri) { 32 } else { SERVICE_MESSAGES };
/// Each has room for one message whatever the others hold.
const CHANNELS: usize = MESSAGES / 2;

/// A service with its messages and the handles of its end of `count`
/// channels whose other end `B` holds.
fn serving(count: usize) -> (System, User, Vec<u64>) {
    let (mut system, user) = connected();
    let quota = Quota {
        messages: MESSAGES as u64,
        handles: 1024,
        ..QUOTA
    };
    assert!(system.create(SERVICE, quota));
    let ends = (0..count)
        .map(|_| {
            let [service, client] = system.channel();
            system.grant(B, client, Rights::READ).unwrap();
            system.grant(SERVICE, service, Rights::WRITE).unwrap()
        })
        .collect();
    (system, user, ends)
}

/// Answers on `end` until it is refused and returns how many were taken.
fn answers(system: &mut System, user: &mut User, end: u64) -> usize {
    (0..=CHANNEL_DEPTH)
        .take_while(|_| {
            call(
                system,
                user,
                SERVICE,
                call::SEND,
                [end, 0x2000, 1, NO_HANDLE],
            ) == 1
        })
        .count()
}

#[test]
fn clients_that_read_nothing_leave_a_service_a_message_for_each_channel() {
    let (mut system, mut user, ends) = serving(CHANNELS);
    let taken: Vec<_> = ends
        .iter()
        .map(|&end| answers(&mut system, &mut user, end))
        .collect();
    let (first, _) = taken.split_at(CHANNELS / CHANNEL_DEPTH);
    assert!(first.iter().all(|&taken| taken == CHANNEL_DEPTH));
    assert!(taken.iter().all(|&taken| taken > 0), "{taken:?}");
}

#[test]
fn one_program_with_every_message_unread_ends_in_a_refusal_that_reading_lifts() {
    let with_room = CHANNELS + CHANNELS / CHANNEL_DEPTH;
    let (mut system, mut user, ends) = serving(with_room + 1);
    for &end in &ends {
        answers(&mut system, &mut user, end);
    }
    let service = &system.processes[SERVICE];
    assert_eq!((service.messages, service.unread), (0, MESSAGES as u64));
    assert!(unread_match(&system));
    let last = *ends.last().unwrap();
    assert_eq!(answers(&mut system, &mut user, last), 0);
    let read = [1, 0x3000, 16, 0x4000];
    assert_eq!(call(&mut system, &mut user, B, call::RECEIVE, read), 1);
    assert_eq!(answers(&mut system, &mut user, last), 1);
    assert!(unread_match(&system));
}

#[test]
fn a_channel_takes_its_whole_depth_while_the_others_hold_less_than_half() {
    let (mut system, mut user, ends) = serving(CHANNELS / CHANNEL_DEPTH + 1);
    let (first, rest) = ends.split_first().unwrap();
    for &end in rest {
        assert_eq!(answers(&mut system, &mut user, end), CHANNEL_DEPTH);
    }
    assert_eq!(answers(&mut system, &mut user, *first), 1);
    let read = [2, 0x3000, 16, 0x4000];
    for _ in 0..CHANNEL_DEPTH {
        assert_eq!(call(&mut system, &mut user, B, call::RECEIVE, read), 1);
    }
    assert_eq!(answers(&mut system, &mut user, *first), CHANNEL_DEPTH - 1);
}

#[test]
fn what_a_program_left_unread_counts_against_its_parent_until_it_is_received() {
    let (mut system, mut user, launcher) = launcher();
    let (_, parent) = split(spawn(&mut system, &mut user, launcher, (0x2000, 5)));
    for _ in 0..3 {
        let sent = [0, 0x2000, 1, NO_HANDLE];
        let sent = call(&mut system, &mut user, FIRST_LAUNCHED, call::SEND, sent);
        assert_eq!(sent, 1);
    }
    system.finish(FIRST_LAUNCHED, crate::UserRun::default());
    assert_eq!(system.processes[A].unread, 3);
    assert!(unread_match(&system));
    let read = [parent, 0x3000, 64, 0x3100];
    assert_eq!(call(&mut system, &mut user, A, call::RECEIVE, read), 1);
    assert_eq!(system.processes[A].unread, 2);
    call(&mut system, &mut user, A, call::CLOSE, [parent, 0, 0, 0]);
    assert_eq!(system.processes[A].unread, 0);
}

#[test]
fn a_program_with_the_number_of_one_that_ended_gets_nothing_for_its_messages() {
    let (mut system, mut user, ends) = serving(1);
    assert_eq!(answers(&mut system, &mut user, ends[0]), CHANNEL_DEPTH);
    system.finish(SERVICE, crate::UserRun::default());
    assert!(system.create(SERVICE, QUOTA));
    let read = [1, 0x3000, 16, 0x4000];
    assert_eq!(call(&mut system, &mut user, B, call::RECEIVE, read), 1);
    assert_eq!(system.processes[SERVICE].messages, QUOTA.messages);
    assert!(unread_match(&system));
}
