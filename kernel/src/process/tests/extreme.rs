//! Channels and messages pushed far over their limits, as `docs/limits.md`
//! asks: the sender is refused with an error, the queue and the kernel's
//! memory stay bounded, other senders keep their room, and everything works
//! again once the queue is drained.

use super::*;

/// Rounds of the long tests: `LIMITS_SCALE` times 100,000, each round
/// flooding a channel past its depth and draining it.
fn rounds() -> u64 {
    let scale = std::env::var("LIMITS_SCALE")
        .ok()
        .and_then(|scale| scale.parse().ok())
        .unwrap_or(1_u64);
    scale.saturating_mul(100_000)
}

/// Messages queued in every channel of `system`, in both directions.
fn queued(system: &System) -> usize {
    system
        .channels
        .iter()
        .flatten()
        .map(|channel| channel.with(|channel| channel.inbox.iter().flatten().count()))
        .sum()
}

fn receive(system: &mut System, user: &mut User) -> u64 {
    call(system, user, B, call::RECEIVE, [0, 0x3000, one(16), 0x4000])
}

/// Sends `count` one-byte messages from `A` on its first channel and
/// returns how many were taken.
fn flood(system: &mut System, user: &mut User, count: usize) -> usize {
    (0..count)
        .filter(|_| send_byte(system, user, 1) == 1)
        .count()
}

#[test]
fn a_channel_flooded_ten_times_over_its_depth_fails_cleanly_and_recovers() {
    let (mut system, mut user) = connected();
    assert_eq!(
        flood(&mut system, &mut user, CHANNEL_DEPTH * 10),
        CHANNEL_DEPTH
    );
    assert_eq!(
        send_byte(&mut system, &mut user, 1),
        Error::WouldBlock.code()
    );
    assert_eq!(queued(&system), CHANNEL_DEPTH);
    assert_eq!(
        system.processes[A].messages,
        QUOTA.messages - CHANNEL_DEPTH as u64
    );
    let other = connect_again(&mut system);
    assert_eq!(send_byte(&mut system, &mut user, other), 1);
    for _ in 0..CHANNEL_DEPTH {
        assert_eq!(receive(&mut system, &mut user), 1);
    }
    assert_eq!(receive(&mut system, &mut user), Error::WouldBlock.code());
    assert_eq!(system.processes[A].messages, QUOTA.messages - 1);
    assert_eq!(flood(&mut system, &mut user, CHANNEL_DEPTH), CHANNEL_DEPTH);
    assert_eq!(queued(&system), CHANNEL_DEPTH + 1);
}

#[test]
fn a_sender_with_an_unbounded_quota_still_queues_only_the_channel_depth() {
    const C: u32 = 9;
    let (mut system, mut user) = connected();
    let unbounded = Quota {
        messages: u64::MAX,
        handles: u64::MAX,
        ..QUOTA
    };
    assert!(system.create(C, unbounded));
    let Some((object, _)) = system.processes[A].handles.with(|handles| handles.get(1)) else {
        panic!("A holds its end");
    };
    let flooder = system.grant(C, object, Rights::WRITE).unwrap();
    let taken = (0..CHANNEL_DEPTH * 10)
        .map(|_| {
            call(
                &mut system,
                &mut user,
                C,
                call::SEND,
                [flooder, 0x2000, 1, 0],
            )
        })
        .filter(|&result| result == 1)
        .count();
    assert_eq!(taken, CHANNEL_DEPTH);
    assert_eq!(
        system.processes[C].messages,
        u64::MAX - CHANNEL_DEPTH as u64
    );
    assert_eq!(
        flood(&mut system, &mut user, CHANNEL_DEPTH * 10),
        CHANNEL_DEPTH
    );
    assert_eq!(queued(&system), CHANNEL_DEPTH * 2);
}

#[test]
fn messages_far_over_the_largest_are_refused_without_charge() {
    let (mut system, mut user) = connected();
    user.memory.insert(0x2000, vec![7; MAX_MESSAGE * 10]);
    for (len, refused) in [
        (MAX_MESSAGE as u64 + 1, Error::BadAddress),
        (message::word(MAX_MESSAGE * 10, 0), Error::BadAddress),
        (MAX_MESSAGE as u64 * 10, Error::BadCall),
        (u64::from(u32::MAX), Error::BadCall),
        (u64::MAX, Error::BadCall),
    ] {
        assert_eq!(
            call(&mut system, &mut user, A, call::SEND, [1, 0x2000, len, 0]),
            refused.code(),
            "{len}"
        );
    }
    assert_eq!(system.processes[A].messages, QUOTA.messages);
    assert_eq!(receive(&mut system, &mut user), Error::WouldBlock.code());
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::SEND,
            [1, 0x2000, MAX_MESSAGE as u64, 0]
        ),
        MAX_MESSAGE as u64
    );
}

#[test]
#[ignore = "long: runs in the nightly pass through `cargo xtask limits-long`"]
fn extreme_millions_of_floods_never_grow_a_channel() {
    let (mut system, mut user) = connected();
    for round in 0..rounds() {
        assert_eq!(
            flood(&mut system, &mut user, CHANNEL_DEPTH + 1),
            CHANNEL_DEPTH,
            "round {round}"
        );
        for _ in 0..CHANNEL_DEPTH {
            assert_eq!(receive(&mut system, &mut user), 1, "round {round}");
        }
        assert_eq!(
            system.processes[A].messages, QUOTA.messages,
            "round {round}"
        );
        assert_eq!(queued(&system), 0, "round {round}");
    }
    assert_eq!(receive(&mut system, &mut user), Error::WouldBlock.code());
    let other = connect_again(&mut system);
    assert_eq!(send_byte(&mut system, &mut user, other), 1);
}
