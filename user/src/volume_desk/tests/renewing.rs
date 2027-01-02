//! A new password for a disk that is open, and what the one before opens
//! after it.

use adkos_vault::header::{COST_FLOOR, Factor, SLOT_RANDOM};

use super::*;
use crate::account::{
    ConfirmDiskCodeRequest, NewDiskCodeRequest, RecoverRequest, RenewDiskRequest, SetTimeRequest,
};

fn renew(desk: &mut Service<'_>, proof: &str, password: &str) -> Result<(), Failure> {
    let request = RenewDiskRequest::default()
        .with_proof(Text(proof))
        .with_password(Text(password));
    match desk.handle(&Request::RenewDisk(request))? {
        Answer::Done => Ok(()),
        _ => panic!("not what a new password answers"),
    }
}

/// The disk of `world` opened with `password`, as a boot leaves it.
fn open<'w>(world: &'w World, password: &str) -> Service<'w> {
    let mut desk = world.boot();
    start(&mut desk, password).unwrap();
    desk
}

/// Asserts that only `password`, of the two, opens the disk, and that the
/// `recovery` code still does.
fn only_opens_with(world: &World, password: &str, recovery: &str) {
    let other = if password == PASSWORD {
        OTHER_PASSWORD
    } else {
        PASSWORD
    };
    assert_eq!(start(&mut world.boot(), other), Err(WRONG));
    assert_eq!(start(&mut world.boot(), recovery), Ok(()));
    assert_eq!(opens(world, password), Ok(()));
    assert_eq!(revocations(world), [revocation(world).0]);
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_new_password_replaces_the_one_before_again_and_again() {
    let (world, recovery) = ready();
    let mut desk = open(&world, PASSWORD);
    let first = revocation(&world);
    assert_eq!(renew(&mut desk, PASSWORD, OTHER_PASSWORD), Ok(()));
    let second = revocation(&world);
    assert_eq!(revocations(&world), [second.0]);
    assert_ne!((first.0, first.1), (second.0, second.1));
    assert_eq!(renew(&mut desk, PASSWORD, WRONG_PASSWORD), Err(WRONG));
    assert_eq!(unlock(&mut desk), Ok(()));
    assert!(world.disk.holds_no_memory());
    only_opens_with(&world, OTHER_PASSWORD, &recovery);

    let mut desk = open(&world, OTHER_PASSWORD);
    assert_eq!(renew(&mut desk, &recovery, WRONG_PASSWORD), Ok(()));
    assert_eq!(renew(&mut desk, WRONG_PASSWORD, PASSWORD), Ok(()));
    only_opens_with(&world, PASSWORD, &recovery);
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn an_older_copy_of_the_disk_does_not_bring_the_old_password_back() {
    let (world, recovery) = ready();
    let mut desk = open(&world, PASSWORD);
    let copied = (
        world.disk.copies.borrow().clone(),
        world.disk.lowest.get(),
        world.disk.epoch.get(),
    );
    assert_eq!(renew(&mut desk, PASSWORD, OTHER_PASSWORD), Ok(()));
    desk.anchor_if_due();
    let anchored = world.disk.epoch.get();
    assert_eq!(world.chip.borrow().counter, Some(anchored));
    assert!(anchored > copied.2);
    drop(desk);

    let current = world.disk.copies.replace(copied.0);
    let lowest = world.disk.lowest.replace(copied.1);
    for epoch in [copied.2, anchored] {
        world.disk.epoch.set(epoch);
        assert_eq!(start(&mut world.boot(), PASSWORD), Err("reseal"));
        assert_eq!(start(&mut world.boot(), OTHER_PASSWORD), Err("reseal"));
    }

    world.disk.copies.replace(current);
    world.disk.lowest.set(lowest);
    world.disk.epoch.set(copied.2);
    let mut desk = world.boot();
    assert_eq!(start(&mut desk, OTHER_PASSWORD), Err("out of step"));
    assert_eq!(start(&mut desk, &recovery), Ok(()));
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_password_is_replaced_only_by_its_owner_and_only_by_a_strong_one() {
    let (world, recovery) = ready();
    let mut desk = world.boot();
    assert!(renew(&mut desk, PASSWORD, OTHER_PASSWORD).is_err());
    start(&mut desk, PASSWORD).unwrap();
    let before = world.disk.copies.borrow().clone();
    let another_disks = code_text(&[9; CODE]);
    let another_disks = core::str::from_utf8(another_disks.expose()).unwrap();
    let shouted = another_disks.to_uppercase();
    for (proof, password, refusal) in [
        (WRONG_PASSWORD, OTHER_PASSWORD, WRONG),
        (another_disks, OTHER_PASSWORD, WRONG),
        (PASSWORD, another_disks, "weak password"),
        (PASSWORD, &shouted, "weak password"),
        ("", OTHER_PASSWORD, WRONG),
        (PASSWORD, "", "weak password"),
        (PASSWORD, "short", "weak password"),
    ] {
        assert_eq!(renew(&mut desk, proof, password), Err(refusal));
    }
    assert_eq!(*world.disk.copies.borrow(), before);
    drop(desk);
    only_opens_with(&world, PASSWORD, &recovery);
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_disk_opened_with_its_recovery_code_keeps_its_password() {
    let (world, recovery) = ready();
    let mut desk = open(&world, &recovery);
    assert_eq!(
        renew(&mut desk, &recovery, OTHER_PASSWORD),
        Err("opened by recovery code")
    );
    only_opens_with(&world, PASSWORD, &recovery);
}

/// The rule the disk's only password was accepted under, as its slot says.
fn rule(world: &World) -> u8 {
    let header = world.disk.header();
    let slot = header.disk_slot().unwrap();
    slot.password().unwrap().policy
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn without_a_tpm_a_disk_password_needs_fourteen_characters() {
    const THIRTEEN: &str = "heron73plumña";
    const FOURTEEN: &str = "heron73plumñas";
    let short = Err("short without a tpm");
    let world = World::default();
    let mut desk = world.boot_without_tpm();
    assert_eq!(setup(&mut desk, "ana", THIRTEEN).map(drop), short);
    assert_eq!(setup(&mut desk, "ana", "heronplum").map(drop), short);
    assert_eq!(
        setup(&mut desk, "ana", "passwordpassword").map(drop),
        Err("weak password")
    );
    assert!(setup(&mut desk, "ana", FOURTEEN).is_ok());
    assert_eq!(rule(&world), 2);
    let mut desk = world.boot_without_tpm();
    start(&mut desk, FOURTEEN).unwrap();
    assert_eq!(renew(&mut desk, FOURTEEN, THIRTEEN), short);
    assert_eq!(renew(&mut desk, FOURTEEN, PASSWORD), Ok(()));
    assert_eq!(rule(&world), 2);

    let world = World::default();
    assert!(setup(&mut world.boot(), "ana", THIRTEEN).is_ok());
    assert_eq!(rule(&world), 1);
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_disk_without_a_tpm_keeps_a_shorter_password_until_it_is_changed() {
    const EIGHT: &str = "heron73p";
    let world = World::default();
    setup(&mut world.boot_without_tpm(), "ana", PASSWORD).unwrap();
    let mut header = world.disk.header();
    header.remove_password_slots();
    let random = [7; SLOT_RANDOM];
    let salt = random.first_chunk().unwrap();
    let password = Password {
        hint: NO_ACCOUNT,
        policy: RULE_WITH_TPM,
        cost: COST_FLOOR,
    };
    let typed = Factor::password(EIGHT.as_bytes(), salt, COST_FLOOR).unwrap();
    let key = world.disk.key();
    header
        .wrap_slot(&NewSlot::Password { password }, &typed, &key, &random)
        .unwrap();
    world.disk.put(&header, &key);

    let mut desk = world.boot_without_tpm();
    start(&mut desk, EIGHT).unwrap();
    assert_eq!(rule(&world), 1);
    assert_eq!(
        renew(&mut desk, EIGHT, "heron73plum"),
        Err("short without a tpm")
    );
    assert_eq!(renew(&mut desk, EIGHT, PASSWORD), Ok(()));
    assert_eq!(rule(&world), 2);
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn without_a_tpm_the_disk_itself_takes_only_the_new_password() {
    let world = World::default();
    let [recovery, ..] = setup(&mut world.boot_without_tpm(), "ana", PASSWORD).unwrap();
    let mut desk = world.boot_without_tpm();
    start(&mut desk, PASSWORD).unwrap();
    assert_eq!(renew(&mut desk, PASSWORD, OTHER_PASSWORD), Ok(()));
    let mut desk = world.boot_without_tpm();
    assert_eq!(start(&mut desk, PASSWORD), Err(WRONG));
    assert_eq!(start(&mut desk, OTHER_PASSWORD), Ok(()));
    assert_eq!(unlock(&mut desk), Ok(()));
    assert_eq!(start(&mut world.boot_without_tpm(), &recovery), Ok(()));
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_tpm_that_fails_before_the_disk_changed_leaves_the_old_password() {
    let (world, recovery) = ready();
    let mut desk = open(&world, PASSWORD);
    let before = world.disk.copies.borrow().clone();
    for call in ["sealable", "define_revocation", "seal"] {
        world.fail(call, "cut");
        for _ in 0..3 {
            assert_eq!(renew(&mut desk, PASSWORD, OTHER_PASSWORD), Err("cut"));
        }
        world.mend();
        assert_eq!(*world.disk.copies.borrow(), before, "{call}");
        assert!(revocations(&world).contains(&revocation(&world).0));
        only_opens_with(&world, PASSWORD, &recovery);
        desk = open(&world, PASSWORD);
    }
    assert_eq!(renew(&mut desk, PASSWORD, OTHER_PASSWORD), Ok(()));
    only_opens_with(&world, OTHER_PASSWORD, &recovery);
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_header_not_stored_for_certain_deletes_no_index_until_the_next_boot() {
    let (world, recovery) = ready();
    let mut desk = open(&world, PASSWORD);
    world.disk.worn.set(true);
    let refused = renew(&mut desk, PASSWORD, OTHER_PASSWORD);
    assert_eq!(refused, Err("storage device"));
    world.disk.worn.set(false);
    assert_eq!(revocations(&world), HANDLES);
    let refused = renew(&mut desk, PASSWORD, OTHER_PASSWORD);
    assert_eq!(refused, Err("disk header in doubt"));
    assert_eq!(set_time(&mut desk, PASSWORD, 9), Ok(()));
    drop(desk);
    only_opens_with(&world, PASSWORD, &recovery);
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_header_the_disk_only_says_it_stored_deletes_no_index() {
    let (world, recovery) = ready();
    let mut desk = open(&world, PASSWORD);
    world.disk.forgets.set(true);
    let refused = renew(&mut desk, PASSWORD, OTHER_PASSWORD);
    assert_eq!(refused, Err("disk header in doubt"));
    assert_eq!(revocations(&world), HANDLES);
    drop(desk);
    only_opens_with(&world, PASSWORD, &recovery);
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn wrong_proofs_wait_with_those_for_an_account() {
    let (world, _) = ready();
    let mut desk = open(&world, PASSWORD);
    for _ in 0..attempts::FREE {
        let refused = renew(&mut desk, WRONG_PASSWORD, OTHER_PASSWORD);
        assert_eq!(refused, Err(WRONG));
    }
    let waits = renew(&mut desk, PASSWORD, OTHER_PASSWORD);
    assert!(waits.is_err() && waits != Err(WRONG));
    assert_eq!(create(&mut desk, "mia", PASSWORD), waits);
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn power_lost_between_the_two_copies_leaves_the_new_password() {
    let (world, recovery) = ready();
    let mut desk = open(&world, PASSWORD);
    world.disk.cut.set(true);
    let refused = renew(&mut desk, PASSWORD, OTHER_PASSWORD);
    assert_eq!(refused, Err(NO_STORAGE));
    assert_eq!(revocations(&world), HANDLES);
    drop(desk);
    world.disk.cut.set(false);
    only_opens_with(&world, OTHER_PASSWORD, &recovery);
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn an_index_the_tpm_kept_is_deleted_on_the_next_boot() {
    let (world, recovery) = ready();
    let mut desk = open(&world, PASSWORD);
    world.fail("remove_revocation", "gone");
    assert_eq!(renew(&mut desk, PASSWORD, OTHER_PASSWORD), Ok(()));
    assert!(world.told("users warning replaced seals may still open reason=gone"));
    assert_eq!(revocations(&world), HANDLES);
    world.mend();
    drop(desk);
    only_opens_with(&world, OTHER_PASSWORD, &recovery);
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_secret_is_sealed_only_to_what_opened_it_on_this_boot() {
    let (world, recovery) = ready();
    let mut desk = open(&world, PASSWORD);
    for (forged, mode) in [
        (Some([4, 9, ROOT_KEY]), Mode::Strict),
        (Some([5, 7, ROOT_KEY]), Mode::Strict),
        (Some([4, 7, 13]), Mode::Strict),
        (None, Mode::NoIommu),
    ] {
        world.chip.borrow_mut().forged = forged;
        world.chip.borrow_mut().mode = Ok(mode);
        let refused = renew(&mut desk, PASSWORD, OTHER_PASSWORD);
        assert_eq!(refused, Err("tampered"));
        assert_eq!(revocations(&world), [revocation(&world).0]);
    }
    world.chip.borrow_mut().mode = Ok(Mode::Strict);
    index_at(&world, (4, 5));
    let refused = renew(&mut desk, PASSWORD, OTHER_PASSWORD);
    assert_eq!(refused, Err(NOT_RAISED));
    assert_eq!(revocations(&world), [revocation(&world).0]);
    drop(desk);
    index_at(&world, (3, 5));
    only_opens_with(&world, PASSWORD, &recovery);
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_header_swapped_on_the_disk_since_it_opened_is_not_replaced() {
    let (world, _) = ready();
    let mut desk = open(&world, PASSWORD);
    let key = world.disk.key();
    let mut other = world.disk.header();
    other.key_generation = other.key_generation.checked_add(1).unwrap();
    world.disk.put(&other, &key);
    let refused = renew(&mut desk, PASSWORD, OTHER_PASSWORD);
    assert_eq!(refused, Err("tampered"));
    assert_eq!(world.disk.header().key_generation, other.key_generation);
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn every_seal_under_the_same_primary_stays_in_its_bank() {
    let (world, recovery) = ready();
    world.chip.borrow_mut().both_banks = true;
    world.kernel.enforced.set(Some((4, 5)));
    assert_eq!(opens(&world, PASSWORD), Ok(()));
    assert_eq!(values(&world), (4, 5));
    let mut desk = open(&world, PASSWORD);
    assert_eq!(renew(&mut desk, PASSWORD, OTHER_PASSWORD), Ok(()));
    assert_eq!(opens(&world, OTHER_PASSWORD), Ok(()));
    world.chip.borrow_mut().counter = None;
    let mut desk = world.boot();
    assert_eq!(start(&mut desk, OTHER_PASSWORD), Err("reseal"));
    assert!(reseal(&mut desk, &recovery, PASSWORD).is_ok());
    assert_eq!(opens(&world, PASSWORD), Ok(()));
}

/// Sets `password` on Ana's account with its recovery code `key`.
fn recover(desk: &mut Service<'_>, key: &str, password: &str) -> Result<(), Failure> {
    let request = RecoverRequest::default()
        .with_name(Text("ana"))
        .with_code(Text(key))
        .with_new(Text(password));
    desk.handle(&Request::Recover(request)).map(drop)
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_forgotten_password_is_replaced_with_the_recovery_code() {
    let world = World::default();
    let [recovery, _, ana] = setup(&mut world.boot(), "ana", PASSWORD).unwrap();
    let copied = world.disk.copies.borrow().clone();
    let mut desk = world.boot();
    assert_eq!(reseal(&mut desk, PASSWORD, OTHER_PASSWORD), Err(WRONG));
    assert_eq!(reseal(&mut desk, &recovery, "short"), Err("weak password"));
    assert_eq!(*world.disk.copies.borrow(), copied);
    assert!(reseal(&mut desk, &recovery, OTHER_PASSWORD).is_ok());
    assert_eq!(unlock(&mut desk), Err("tpm changed"));
    assert_eq!(recover(&mut desk, &ana, PASSWORD), Ok(()));
    drop(desk);
    only_opens_with(&world, OTHER_PASSWORD, &recovery);

    world.disk.copies.replace(copied);
    assert_eq!(start(&mut world.boot(), PASSWORD), Err("reseal"));
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_forgotten_password_is_not_replaced_after_another_loader() {
    let (world, recovery) = ready();
    let before = world.disk.copies.borrow().clone();
    world.chip.borrow_mut().boot[0] ^= 1;
    let refused = reseal(&mut world.boot(), &recovery, OTHER_PASSWORD);
    assert_eq!(refused, Err("tpm changed"));
    assert_eq!(*world.disk.copies.borrow(), before);
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_forgotten_password_is_not_replaced_for_a_boot_forged_on_the_bus() {
    let (world, recovery) = ready();
    let before = world.disk.copies.borrow().clone();
    for forged in [[5, 7, ROOT_KEY], [4, 9, ROOT_KEY]] {
        let mut desk = world.boot();
        world.chip.borrow_mut().forged = Some(forged);
        assert_eq!(
            reseal(&mut desk, &recovery, OTHER_PASSWORD),
            Err("tampered")
        );
        world.chip.borrow_mut().forged = None;
        assert_eq!(*world.disk.copies.borrow(), before);
    }
    only_opens_with(&world, PASSWORD, &recovery);
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_forgotten_password_replaced_after_an_update_leaves_it_seen() {
    let (world, recovery) = ready();
    world.kernel.enforced.set(Some((4, 6)));
    assert!(reseal(&mut world.boot(), &recovery, OTHER_PASSWORD).is_ok());
    world.kernel.enforced.set(Some((3, 5)));
    let mut desk = world.boot();
    assert_eq!(start(&mut desk, OTHER_PASSWORD), Ok(()));
    assert_eq!(unlock(&mut desk), Err(super::release::NEWER_SEEN));
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn without_a_tpm_a_forgotten_password_is_replaced_once_the_code_opened_the_disk() {
    let world = World::default();
    let [recovery, ..] = setup(&mut world.boot_without_tpm(), "ana", PASSWORD).unwrap();
    let mut desk = world.boot_without_tpm();
    assert_eq!(
        reseal(&mut desk, &recovery, OTHER_PASSWORD),
        Err("bad request")
    );
    assert_eq!(start(&mut desk, &recovery), Ok(()));
    assert_eq!(renew(&mut desk, &recovery, OTHER_PASSWORD), Ok(()));
    assert_eq!(start(&mut world.boot_without_tpm(), OTHER_PASSWORD), Ok(()));
}

fn set_time(desk: &mut Service<'_>, proof: &str, nanoseconds: u64) -> Result<(), Failure> {
    let request = SetTimeRequest::default()
        .with_proof(Text(proof))
        .with_nanoseconds(nanoseconds)
        .with_at(7);
    desk.handle(&Request::SetTime(request)).map(drop)
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn only_the_owner_of_an_open_disk_sets_the_time() {
    let (world, recovery) = ready();
    let mut desk = world.boot();
    assert!(set_time(&mut desk, PASSWORD, 9).is_err());
    start(&mut desk, PASSWORD).unwrap();
    assert_eq!(set_time(&mut desk, WRONG_PASSWORD, 9), Err(WRONG));
    assert_eq!(set_time(&mut desk, "", 9), Err(WRONG));
    assert_eq!(world.kernel.time.get(), None);
    assert_eq!(set_time(&mut desk, PASSWORD, 9), Ok(()));
    assert_eq!(world.kernel.time.get(), Some((9, 7)));
    assert_eq!(set_time(&mut desk, PASSWORD, 0), Err("bad time"));
    let mut desk = open(&world, &recovery);
    assert_eq!(set_time(&mut desk, &recovery, 8), Ok(()));
    assert_eq!(world.kernel.time.get(), Some((8, 7)));
}

fn new_code(desk: &mut Service<'_>, proof: &str) -> Result<String, Failure> {
    let request = NewDiskCodeRequest::default().with_proof(Text(proof));
    match desk.handle(&Request::NewDiskCode(request))? {
        Answer::DiskCode(code) => Ok(code.expose().clone()),
        _ => panic!("not what a new code answers"),
    }
}

fn confirm_code(desk: &mut Service<'_>, proof: &str, end: &str) -> Result<(), Failure> {
    let request = ConfirmDiskCodeRequest::default()
        .with_proof(Text(proof))
        .with_end(Text(end));
    desk.handle(&Request::ConfirmDiskCode(request)).map(drop)
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_new_recovery_code_replaces_the_old_one_only_once_its_end_is_typed() {
    let (world, old) = ready();
    let mut desk = open(&world, PASSWORD);
    let before = world.disk.copies.borrow().clone();
    assert_eq!(
        confirm_code(&mut desk, PASSWORD, end_of(&old)),
        Err("bad request")
    );
    assert_eq!(new_code(&mut desk, WRONG_PASSWORD), Err(WRONG));
    let skipped = new_code(&mut desk, PASSWORD).unwrap();
    let new = new_code(&mut desk, PASSWORD).unwrap();
    assert_ne!(skipped, new);
    for end in [end_of(&old), end_of(&skipped), &new] {
        assert_eq!(confirm_code(&mut desk, PASSWORD, end), Err("wrong code"));
    }
    let refused = confirm_code(&mut desk, WRONG_PASSWORD, end_of(&new));
    assert_eq!(refused, Err(WRONG));
    assert_eq!(*world.disk.copies.borrow(), before);
    assert_eq!(start(&mut world.boot(), &old), Ok(()));

    assert_eq!(confirm_code(&mut desk, "", ""), Ok(()));
    let forgotten = confirm_code(&mut desk, PASSWORD, end_of(&new));
    assert_eq!(forgotten, Err("bad request"));
    assert_eq!(*world.disk.copies.borrow(), before);
    let new = new_code(&mut desk, PASSWORD).unwrap();
    let counted = world.chip.borrow().counter;
    assert_eq!(confirm_code(&mut desk, PASSWORD, end_of(&new)), Ok(()));
    desk.anchor_if_due();
    assert!(world.chip.borrow().counter > counted);
    let again = confirm_code(&mut desk, PASSWORD, end_of(&new));
    assert_eq!(again, Err("bad request"));
    assert_eq!(create(&mut desk, "bob", &old), Err(WRONG));
    assert_eq!(create(&mut desk, "bob", &new), Ok(()));
    drop(desk);
    assert_eq!(start(&mut world.boot(), &old), Err(WRONG));
    assert_eq!(start(&mut world.boot(), &new), Ok(()));
    assert_eq!(opens(&world, PASSWORD), Ok(()));
    assert!(world.disk.holds_no_memory());
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_boot_the_code_opened_takes_the_code_alone_to_replace_it() {
    let (world, old) = ready();
    let mut desk = open(&world, &old);
    let closed = new_code(&mut desk, PASSWORD);
    assert_eq!(closed, Err("opened by recovery code"));
    let new = new_code(&mut desk, &old).unwrap();
    assert_eq!(confirm_code(&mut desk, &old, end_of(&new)), Ok(()));
    assert_eq!(start(&mut world.boot(), &old), Err(WRONG));
    assert_eq!(start(&mut world.boot(), &new), Ok(()));
    assert_eq!(opens(&world, PASSWORD), Ok(()));
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_new_password_and_a_new_code_keep_each_other() {
    let (world, old) = ready();
    let mut desk = open(&world, PASSWORD);
    let new = new_code(&mut desk, PASSWORD).unwrap();
    assert_eq!(renew(&mut desk, PASSWORD, OTHER_PASSWORD), Ok(()));
    let end = end_of(&new);
    assert_eq!(confirm_code(&mut desk, PASSWORD, end), Err(WRONG));
    assert_eq!(confirm_code(&mut desk, OTHER_PASSWORD, end), Ok(()));
    drop(desk);
    only_opens_with(&world, OTHER_PASSWORD, &new);
    assert_eq!(start(&mut world.boot(), &old), Err(WRONG));
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_new_password_costs_what_the_machine_bears_and_opens() {
    let (world, recovery) = ready();
    let passes = || {
        let header = world.disk.header();
        let [slot] = &header.password_slots(NO_ACCOUNT)[..] else {
            panic!("not one password slot");
        };
        slot.password().unwrap().cost.passes
    };
    assert_eq!(passes(), 3);
    for (pace, asked, before, after) in [
        (500, 6, PASSWORD, OTHER_PASSWORD),
        (1, 16, OTHER_PASSWORD, PASSWORD),
    ] {
        let mut desk = open(&world, before);
        world.kernel.pace.set(pace);
        assert_eq!(renew(&mut desk, before, after), Ok(()));
        world.kernel.pace.set(0);
        assert_eq!(passes(), asked);
        only_opens_with(&world, after, &recovery);
    }
}
