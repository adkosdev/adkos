//! Launches pushed past their limits: signed images of `MAX_IMAGE` bytes
//! and more, up to `u64::MAX`, quotas asked one over, ten times over and of
//! `u64::MAX`, and a launcher that launches in a loop, each child taking one
//! `LAUNCH_SHARE`th of what its parent can spare, or relaunches children
//! that end. Above a limit a launch is refused before anything is read,
//! started or lent, and the launcher keeps working within it.

use super::*;

use super::launch::MAX_SIGNED_IMAGE;

/// Where a program's bytes would be, never written by these tests.
const NOWHERE: u64 = 0x9000;
/// Handles a launch grants its launcher: the child's exit and its channel.
const GRANTED: usize = 2;

/// The most pages a child gets by default: one `LAUNCH_SHARE`th of the free
/// memory, in 4 KiB pages.
fn page_share(user: &mut User) -> u64 {
    user.stats().free_kib / 4 / LAUNCH_SHARE
}

/// A load of `len` bytes from memory the test never fills.
fn load_claiming(system: &mut System, user: &mut User, launcher: u64, len: u64) -> u64 {
    user.memory
        .insert(0x2400, Launch::default().encode().to_vec());
    call(
        system,
        user,
        A,
        call::LOAD,
        [launcher, NOWHERE, len, 0x2400],
    )
}

/// An image of `len` bytes that the trusted key signed.
fn signed_image(len: u64) -> Vec<u8> {
    signed(&vec![0x90; usize::try_from(len).unwrap()])
}

#[test]
#[cfg_attr(miri, ignore = "hashes and signs a 1 MiB image, minutes under Miri")]
fn a_signed_image_of_max_image_bytes_launches() {
    let (mut system, mut user, launcher) = launcher();
    let bytes = signed_image(MAX_IMAGE);
    assert_eq!(bytes.len() as u64, MAX_SIGNED_IMAGE);
    let started = load(&mut system, &mut user, launcher, bytes);
    assert!(Error::decode(started).is_ok());
    let image = usize::try_from(MAX_IMAGE).unwrap();
    assert_eq!(user.started, [(FIRST_LAUNCHED, image, 0)]);
}

#[test]
#[cfg_attr(miri, ignore = "hashes and signs a 1 MiB image, minutes under Miri")]
fn a_signed_image_one_byte_over_max_image_is_refused_unread() {
    let (mut system, mut user, launcher) = launcher();
    let bytes = signed_image(MAX_IMAGE.saturating_add(1));
    let refused = load(&mut system, &mut user, launcher, bytes);
    assert_eq!(refused, Error::BadAddress.code());
    assert!(user.started.is_empty() && user.audit.is_empty());
    let started = load(&mut system, &mut user, launcher, signed(b"program"));
    assert!(Error::decode(started).is_ok());
}

#[test]
fn images_ten_times_max_image_and_of_u64_max_bytes_are_refused_unread() {
    let (mut system, mut user, launcher) = launcher();
    for len in [
        MAX_IMAGE.saturating_mul(10),
        MAX_SIGNED_IMAGE.saturating_mul(10),
        u64::MAX,
    ] {
        let refused = load_claiming(&mut system, &mut user, launcher, len);
        assert_eq!(refused, Error::BadAddress.code(), "{len}");
    }
    assert!(user.started.is_empty() && user.audit.is_empty());
    assert_eq!(system.live(), (1, 0));
}

#[test]
fn signed_images_past_max_signed_image_are_refused_unread() {
    let (mut system, mut user, launcher) = launcher();
    for len in [
        0,
        adkos_sign::SIGNATURE as u64,
        MAX_SIGNED_IMAGE.saturating_add(1),
        MAX_SIGNED_IMAGE.saturating_mul(10),
        u64::MAX,
    ] {
        let refused = load_claiming(&mut system, &mut user, launcher, len);
        assert_eq!(refused, Error::BadAddress.code(), "{len}");
    }
    assert!(user.started.is_empty() && user.audit.is_empty());
}

#[test]
#[cfg_attr(miri, ignore = "reads a MAX_SIGNED_IMAGE image, minutes under Miri")]
fn a_signed_image_at_max_signed_image_is_read_and_checked() {
    let (mut system, mut user, launcher) = launcher();
    let at_limit = load_claiming(&mut system, &mut user, launcher, MAX_SIGNED_IMAGE);
    assert_eq!(at_limit, Error::AccessDenied.code());
}

/// Launches `tries` times in a row and checks that each child took at most
/// one `LAUNCH_SHARE`th of what its parent had left, and that the parent and
/// its children together hold no more messages and programs than the parent
/// had; returns the children.
fn launch_in_a_loop(system: &mut System, user: &mut User, launcher: u64, tries: usize) -> usize {
    let pages = page_share(user);
    let (mut messages_out, mut programs_out) = (0, 0);
    let mut children = 0_usize;
    for _ in 0..tries {
        let parent = &system.processes[A];
        let (messages, programs) = (parent.messages, parent.programs);
        let spare = parent
            .handles
            .with(|handles| handles.spare())
            .saturating_sub(GRANTED) as u64;
        if Error::decode(spawn(system, user, launcher, (0x2000, 5))).is_err() {
            continue;
        }
        let id = system.launched.keys().copied().max().unwrap();
        let child = &system.processes[id];
        assert!(child.budget <= pages);
        assert!(child.messages <= messages / LAUNCH_SHARE);
        assert!(child.programs <= programs.saturating_sub(1) / LAUNCH_SHARE);
        assert!(child.handles.with(|handles| handles.limit()) as u64 <= spare / LAUNCH_SHARE);
        messages_out = child.messages.saturating_add(messages_out);
        programs_out = child
            .programs
            .saturating_add(1)
            .saturating_add(programs_out);
        children = children.saturating_add(1);
    }
    let parent = &system.processes[A];
    assert_eq!(parent.messages.saturating_add(messages_out), QUOTA.messages);
    assert_eq!(parent.programs.saturating_add(programs_out), QUOTA.programs);
    children
}

#[test]
fn a_launcher_in_a_loop_takes_no_more_than_its_share() {
    let (mut system, mut user, launcher) = launcher();
    let times = if cfg!(miri) { 2 } else { 10 };
    let tries = usize::try_from(QUOTA.programs.saturating_mul(times)).unwrap();
    let children = launch_in_a_loop(&mut system, &mut user, launcher, tries);
    assert!(children > 1 && (children as u64) < QUOTA.programs);
    let first = &system.processes[FIRST_LAUNCHED];
    assert_eq!(first.messages, QUOTA.messages / LAUNCH_SHARE);
    assert_eq!(first.budget, page_share(&mut user));
    assert!(system.processes[A].messages > 0);
    assert!(system.processes[A].handles.with(|handles| handles.spare()) > GRANTED);
    let allocated = call(&mut system, &mut user, A, call::ALLOCATE, [PAGE, 0, 0, 0]);
    assert!(Error::decode(allocated).is_ok());
}

/// On a small machine the launcher's budget is under a quarter of the free
/// memory, and a launch that names no pages must not take all of it.
#[test]
fn a_launch_without_a_quota_leaves_a_small_launcher_most_of_its_pages() {
    const BUDGET: u64 = 1000;
    let (mut system, mut user, launcher) = launcher();
    let parent = system.processes.get_mut(A).unwrap();
    parent.budget = BUDGET;
    assert!(BUDGET < page_share(&mut user));
    let tables = system.processes[A].spare_tables();
    let mut left = BUDGET;
    for id in FIRST_LAUNCHED..FIRST_LAUNCHED + 2 {
        let started = launch_with(&mut system, &mut user, launcher, Launch::default());
        assert!(Error::decode(started).is_ok());
        assert_eq!(system.processes[id].budget, left / LAUNCH_SHARE);
        left -= left / LAUNCH_SHARE;
        let parent = &system.processes[A];
        assert_eq!(parent.budget - parent.used, left);
        assert!(parent.spare_tables() >= tables / LAUNCH_SHARE);
    }
    let allocated = call(
        &mut system,
        &mut user,
        A,
        call::ALLOCATE,
        [16 * PAGE, 0, 0, 0],
    );
    assert!(Error::decode(allocated).is_ok());
}

#[test]
fn a_launcher_cannot_hand_its_launcher_on_to_nest_launches_past_its_share() {
    let (mut system, mut user, launcher) = launcher();
    let spare = system.processes[A].handles.with(|handles| handles.spare());
    user.memory.insert(0x2800, launcher.to_le_bytes().to_vec());
    let nesting = Launch {
        handles: (0x2800, 1),
        ..Launch::default()
    };
    let refused = launch_with(&mut system, &mut user, launcher, nesting);
    assert_eq!(refused, Error::AccessDenied.code());
    assert!(user.started.is_empty());
    let parent = &system.processes[A];
    assert_eq!(parent.programs, QUOTA.programs);
    assert_eq!(parent.handles.with(|handles| handles.spare()), spare);
    assert_eq!(parent.messages, QUOTA.messages);
}

#[test]
fn quotas_one_over_ten_times_over_or_of_u64_max_are_refused() {
    const BUDGET: u64 = 10;
    let (mut system, mut user, launcher) = launcher();
    system.processes.get_mut(A).unwrap().budget = BUDGET;
    let spare = system.processes[A]
        .handles
        .with(|handles| handles.spare())
        .saturating_sub(GRANTED) as u64;
    let asking = |pages, handles, messages, programs| Launch {
        quota: lending(Quota {
            pages,
            handles,
            messages,
            programs,
        }),
        ..Launch::default()
    };
    let message_share = QUOTA.messages / LAUNCH_SHARE;
    for asked in [
        asking(BUDGET.saturating_add(1), 0, 0, 0),
        asking(BUDGET.saturating_mul(10), 0, 0, 0),
        asking(u64::MAX, 0, 0, 0),
        asking(0, spare.saturating_add(1), 0, 0),
        asking(0, u64::MAX, 0, 0),
        asking(0, 0, QUOTA.messages.saturating_add(1), 0),
        asking(0, 0, message_share.saturating_mul(10), 0),
        asking(0, 0, u64::MAX, 0),
        asking(0, 0, 0, QUOTA.programs),
        asking(0, 0, 0, u64::MAX),
    ] {
        let refused = launch_with(&mut system, &mut user, launcher, asked);
        assert_eq!(refused, Error::NoMemory.code(), "{asked:?}");
    }
    assert!(user.started.is_empty());
    let parent = &system.processes[A];
    assert_eq!((parent.used, parent.messages), (0, QUOTA.messages));
    assert_eq!(parent.programs, QUOTA.programs);
    let everything = asking(
        BUDGET,
        spare,
        QUOTA.messages,
        QUOTA.programs.saturating_sub(1),
    );
    let within = launch_with(&mut system, &mut user, launcher, everything);
    assert!(Error::decode(within).is_ok());
    let parent = &system.processes[A];
    assert_eq!(
        (parent.used, parent.messages, parent.programs),
        (BUDGET, 0, 0)
    );
}

#[test]
#[ignore = "long: runs in the nightly pass through `cargo xtask limits-long`"]
fn extreme_a_million_launches_take_no_more_than_the_share() {
    let (mut system, mut user, launcher) = launcher();
    let children = launch_in_a_loop(&mut system, &mut user, launcher, 1_000_000);
    assert!(children > 1 && (children as u64) < QUOTA.programs);
    let first = &system.processes[FIRST_LAUNCHED];
    assert_eq!(first.messages, QUOTA.messages / LAUNCH_SHARE);
    assert_eq!(first.budget, page_share(&mut user));
    assert!(system.processes[A].messages > 0);
    assert_eq!(system.live().0, children.saturating_add(1));
}

/// Launches a child, lets it queue a message its parent never reads, ends
/// it and closes both handles of the launch, `rounds` times; after each
/// round the launcher holds exactly what it held before the first. Returns
/// the messages each child got, the same every round.
fn relaunch_in_a_loop(system: &mut System, user: &mut User, launcher: u64, rounds: usize) -> u64 {
    let held = |system: &System| {
        let parent = &system.processes[A];
        (
            parent.handles.with(|handles| handles.spare()),
            parent.messages,
            parent.programs,
            parent.used,
        )
    };
    let before = held(system);
    let mut lent = None;
    for round in 0..rounds {
        let (process, parent) = split(spawn(system, user, launcher, (0x2000, 5)));
        let child = system.launched.keys().copied().max().unwrap();
        let messages = system.processes[child].messages;
        assert_eq!(*lent.get_or_insert(messages), messages, "round {round}");
        let sent = call(system, user, child, call::SEND, [0, 0x2000, 1, NO_HANDLE]);
        assert_eq!(sent, 1, "round {round}");
        system.finish(child, crate::UserRun::default());
        call(system, user, A, call::CLOSE, [process, 0, 0, 0]);
        call(system, user, A, call::CLOSE, [parent, 0, 0, 0]);
        assert_eq!(held(system), before, "round {round}");
        assert_eq!(system.live(), (1, 0), "round {round}");
    }
    assert!(system.exits.iter().all(Option::is_none));
    assert!(system.exits.len() <= 1);
    lent.unwrap_or_default()
}

#[test]
fn children_relaunched_ten_times_the_program_quota_leave_the_launcher_whole() {
    let (mut system, mut user, launcher) = launcher();
    let times = if cfg!(miri) { 2 } else { 10 };
    let rounds = usize::try_from(QUOTA.programs.saturating_mul(times)).unwrap();
    let lent = relaunch_in_a_loop(&mut system, &mut user, launcher, rounds);
    assert_eq!(lent, QUOTA.messages / LAUNCH_SHARE);
}

#[test]
#[ignore = "long: runs in the nightly pass through `cargo xtask limits-long`"]
fn extreme_a_million_children_relaunched_leave_the_launcher_whole() {
    let (mut system, mut user, launcher) = launcher();
    let lent = relaunch_in_a_loop(&mut system, &mut user, launcher, 1_000_000);
    assert_eq!(lent, QUOTA.messages / LAUNCH_SHARE);
}
