//! The disk anchored in the TPM while the machine runs, and what a copy of it
//! from before is worth.

use alloc::format;

use super::*;
use crate::account::{
    ClaimRequest, PasswordRequest, RecoverRequest, RemoveRequest, RenewRecoveryRequest,
};
use crate::volume_desk::anchor::MOST_SAVED;

const MINUTE: u64 = 60_000;
const DAY: u64 = 24 * 60 * MINUTE;
const TEN_MINUTES: u64 = 10 * MINUTE;

fn counter(world: &World) -> u64 {
    world.chip.borrow().counter.unwrap()
}

fn open(world: &World) -> Service<'_> {
    let mut desk = world.boot();
    start(&mut desk, PASSWORD).unwrap();
    assert_eq!(world.disk.epoch.get(), counter(world));
    desk
}

fn passes(world: &World, desk: &mut Service<'_>, milliseconds: u64) {
    let now = world.kernel.now.get();
    world.kernel.now.set(now.checked_add(milliseconds).unwrap());
    desk.anchor_if_due();
}

fn change_password(desk: &mut Service<'_>, old: &str, new: &str) {
    let change = PasswordRequest::default()
        .with_name(Text("ana"))
        .with_old(Text(old))
        .with_new(Text(new));
    desk.handle(&Request::Password(change)).unwrap();
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_copy_from_before_a_password_changed_no_longer_opens_alone() {
    let (world, recovery) = ready();
    let mut desk = open(&world);
    let copied = world.disk.epoch.get();
    world.disk.written.set(true);
    change_password(&mut desk, PASSWORD, OTHER_PASSWORD);
    desk.anchor_if_due();
    let anchored = copied.checked_add(1).unwrap();
    assert_eq!(
        (world.disk.epoch.get(), counter(&world)),
        (anchored, anchored)
    );
    assert!(world.told(&format!("users anchored the disk epoch={anchored}")));
    drop(desk);

    world.disk.epoch.set(copied);
    let mut desk = world.boot();
    assert_eq!(start(&mut desk, PASSWORD), Err("out of step"));
    assert_eq!(start(&mut desk, &recovery), Ok(()));
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn only_what_locks_someone_out_is_anchored_at_once() {
    let (world, _) = ready();
    let mut desk = open(&world);
    let opened = counter(&world);
    world.disk.written.set(true);
    let wrong = PasswordRequest::default()
        .with_name(Text("ana"))
        .with_old(Text(WRONG_PASSWORD))
        .with_new(Text(OTHER_PASSWORD));
    assert!(desk.handle(&Request::Password(wrong)).is_err());
    desk.anchor_if_due();
    assert_eq!(counter(&world), opened, "nothing changed");
    passes(&world, &mut desk, TEN_MINUTES - 1);
    assert_eq!(counter(&world), opened, "not yet");
    passes(&world, &mut desk, 1);
    assert_eq!(counter(&world), opened + 1);
    for _ in 0..10 {
        passes(&world, &mut desk, TEN_MINUTES);
    }
    assert_eq!(counter(&world), opened + 1, "nothing written since");
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_disk_written_without_rest_wears_the_tpm_twelve_times_a_day() {
    let (world, _) = ready();
    let mut desk = open(&world);
    let opened = counter(&world);
    let writes = |desk: &mut Service<'_>, milliseconds| {
        world.disk.written.set(true);
        passes(&world, desk, milliseconds);
    };
    for _ in 0..30 * DAY / TEN_MINUTES {
        writes(&mut desk, TEN_MINUTES);
    }
    let anchors = counter(&world) - opened;
    assert!((30 * 12 - 1..=30 * 12 + 2).contains(&anchors), "{anchors}");

    let before = counter(&world);
    for _ in 0..10 {
        desk.anchor_soon();
        writes(&mut desk, 0);
    }
    assert_eq!(counter(&world), before + 2, "what was kept for this");
    for _ in 0..12 {
        writes(&mut desk, TEN_MINUTES);
    }
    assert_eq!(counter(&world), before + 3, "it did not forget the last");

    writes(&mut desk, u64::MAX / 2);
    for _ in 0..100 {
        desk.anchor_soon();
        writes(&mut desk, 0);
    }
    let most = before + 3 + MOST_SAVED;
    assert_eq!(counter(&world), most, "however long it rested");
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn an_anchor_cut_or_failed_at_any_step_leaves_a_disk_that_opens() {
    for call in ["epoch", "record", "advance"] {
        let (world, _) = ready();
        let mut desk = open(&world);
        let opened = counter(&world);
        world.disk.written.set(true);
        match call {
            "record" => world.disk.unrecorded.set(true),
            _ => world.fail(call, "refused"),
        }
        desk.anchor_soon();
        desk.anchor_if_due();
        for _ in 0..2 {
            passes(&world, &mut desk, TEN_MINUTES);
        }
        assert_eq!(counter(&world), opened);
        let said = world.kernel.said.borrow();
        let failed = said.iter().filter(|line| line.contains("cannot anchor"));
        assert_eq!(failed.count(), 1, "{call}: {said:?}");
        drop(said);
        world.mend();
        world.disk.unrecorded.set(false);
        assert_eq!(opens(&world, PASSWORD), Ok(()), "{call}: cut there");
    }
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn an_anchor_the_tpm_did_not_finish_is_finished_without_new_writes() {
    let (world, _) = ready();
    let mut desk = open(&world);
    let opened = counter(&world);
    world.disk.written.set(true);
    world.fail("advance", "refused");
    passes(&world, &mut desk, TEN_MINUTES);
    assert_eq!(
        (world.disk.epoch.get(), counter(&world)),
        (opened + 1, opened)
    );
    world.mend();
    passes(&world, &mut desk, 2 * 60 * MINUTE);
    assert_eq!(
        (world.disk.epoch.get(), counter(&world)),
        (opened + 1, opened + 1)
    );
    assert!(world.told("users anchored the disk"));
    assert!(desk.next_anchor_check() > 0);

    world.chip.borrow_mut().counter = Some(opened + 9);
    world.disk.written.set(true);
    passes(&world, &mut desk, 2 * 60 * MINUTE);
    assert_eq!(world.disk.epoch.get(), counter(&world), "moved by another");
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_disk_not_checked_against_the_counter_is_not_anchored() {
    let (world, recovery) = ready();
    world.disk.written.set(true);
    let recorded = world.disk.epoch.get();
    let mut desk = world.boot_without_tpm();
    start(&mut desk, &recovery).unwrap();
    desk.anchor_soon();
    passes(&world, &mut desk, DAY);
    assert_eq!(world.disk.epoch.get(), recorded);
    assert_eq!(desk.next_anchor_check(), crate::FOREVER);
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_copy_from_after_a_failed_anchor_does_not_outlive_a_new_password() {
    let (world, _) = ready();
    let mut desk = open(&world);
    let opened = counter(&world);
    world.disk.written.set(true);
    world.fail("advance", "refused");
    passes(&world, &mut desk, TEN_MINUTES);
    world.mend();
    let copied = world.disk.epoch.get();
    change_password(&mut desk, PASSWORD, OTHER_PASSWORD);
    desk.anchor_if_due();
    assert!(
        !world.told("users anchored the disk"),
        "the copy still opens"
    );
    assert_eq!(desk.next_anchor_check(), 0);
    desk.anchor_if_due();
    assert_eq!((copied, counter(&world)), (opened + 1, opened + 2));
    assert!(world.told("users anchored the disk"));
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn whatever_takes_a_way_into_an_account_away_is_anchored_at_once() {
    let (world, _) = ready();
    let mut desk = open(&world);
    let mut expected = counter(&world);
    let mut anchored = |desk: &mut Service<'_>, times| {
        desk.anchor_if_due();
        expected += times;
        counter(&world) == expected
    };
    let create = CreateRequest::default()
        .with_name(Text("eva"))
        .with_proof(Text(PASSWORD));
    let Ok(Answer::Pending(code)) = desk.handle(&Request::Create(create)) else {
        panic!("no code");
    };
    assert!(anchored(&mut desk, 0), "a new account takes nothing away");
    let claim = ClaimRequest::default()
        .with_name(Text("eva"))
        .with_code(Text(code.expose()))
        .with_password(Text(PASSWORD));
    let renew = RenewRecoveryRequest::default()
        .with_name(Text("eva"))
        .with_password(Text(PASSWORD));
    let remove = RemoveRequest::default()
        .with_name(Text("eva"))
        .with_proof(Text(OTHER_PASSWORD));
    desk.handle(&Request::Claim(claim)).unwrap();
    assert!(anchored(&mut desk, 1), "claim");
    let Ok(Answer::Renewed(recovery)) = desk.handle(&Request::RenewRecovery(renew)) else {
        panic!("no recovery key");
    };
    assert!(anchored(&mut desk, 1), "renew");
    let recover = RecoverRequest::default()
        .with_name(Text("eva"))
        .with_code(Text(recovery.expose()))
        .with_new(Text(OTHER_PASSWORD));
    desk.handle(&Request::Recover(recover)).unwrap();
    assert!(anchored(&mut desk, 1), "recover");
    desk.handle(&Request::Remove(remove)).unwrap();
    assert!(anchored(&mut desk, 1), "remove");
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn an_anchor_whose_record_went_unheard_is_neither_forgotten_nor_believed() {
    for changes_later in [false, true] {
        let (world, _) = ready();
        let mut desk = open(&world);
        let opened = counter(&world);
        world.disk.unheard.set(true);
        change_password(&mut desk, PASSWORD, OTHER_PASSWORD);
        desk.anchor_if_due();
        assert_eq!(
            (world.disk.epoch.get(), counter(&world)),
            (opened + 1, opened)
        );
        if changes_later {
            change_password(&mut desk, OTHER_PASSWORD, PASSWORD);
        } else {
            passes(&world, &mut desk, TEN_MINUTES);
        }
        desk.anchor_if_due();
        assert_eq!(world.told("users anchored the disk"), !changes_later);
        desk.anchor_if_due();
        assert!(world.told("users anchored the disk"));
        let anchors = if changes_later { 2 } else { 1 };
        assert_eq!(counter(&world), opened + anchors);
    }
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_change_that_fails_half_way_is_anchored_too() {
    let mut anchored = false;
    for left in 0..100 {
        let (world, _) = ready();
        let mut desk = open(&world);
        let opened = counter(&world);
        world.disk.writes_left.set(Some(left));
        let change = PasswordRequest::default()
            .with_name(Text("ana"))
            .with_old(Text(PASSWORD))
            .with_new(Text(OTHER_PASSWORD));
        if desk.handle(&Request::Password(change)).is_ok() {
            assert!(anchored, "the last write is the new password");
            return;
        }
        world.disk.written.set(true);
        desk.anchor_if_due();
        anchored = counter(&world) != opened;
    }
    panic!("the password never changed");
}
