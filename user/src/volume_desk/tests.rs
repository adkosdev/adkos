mod anchor;
mod crashes;
mod keyboard;
mod only_read;
mod renewing;
mod serving;
mod world;

use alloc::vec;

use adkos_tpm::revocation::HANDLES;
use adkos_vault::attempts;
use adkos_vault::disk_secret::code_text;
use adkos_vault::header::{Kind, MAX_HEADER, Slot};
use adkos_wire::Text;

use super::release::NEWER_SEEN;
use super::*;
use crate::account::{
    ConfirmRequest, CreateRequest, Disk as State, DiskRequest, ListRequest, ResealRequest,
    SetupRequest, StartRequest, UnlockRequest,
};
use crate::tests::machine::Kernel;
use world::{PARTITION, ROOT_KEY, WithTheKey, World};

const PASSWORD: &str = "correct horse 1";
const OTHER_PASSWORD: &str = "battery staple 2";
const WRONG_PASSWORD: &str = "wrong horse 3";

type Service<'w> = VolumeDesk<&'w world::Disk, &'w Kernel, &'w world::Chips>;

/// Makes a new volume and answers its recovery code and a server's secret.
fn make(desk: &mut Service<'_>, name: &str, password: &str) -> Result<[String; 2], Failure> {
    let request = SetupRequest::default()
        .with_name(Text(name))
        .with_password(Text(password));
    match desk.handle(&Request::Setup(request))? {
        Answer::Setup { recovery, secret } => {
            Ok([recovery, secret].map(|text| text.expose().clone()))
        }
        _ => panic!("not what a setup answers"),
    }
}

/// Types back `end` and answers the first account's recovery key.
fn confirm(desk: &mut Service<'_>, end: &str) -> Result<String, Failure> {
    let request = ConfirmRequest::default().with_end(Text(end));
    match desk.handle(&Request::Confirm(request))? {
        Answer::Confirmed(account) => Ok(account.expose().clone()),
        _ => panic!("not what a confirmation answers"),
    }
}

fn end_of(code: &str) -> &str {
    code.rsplit('-').next().unwrap()
}

fn setup(desk: &mut Service<'_>, name: &str, password: &str) -> Result<[String; 3], Failure> {
    let [recovery, secret] = make(desk, name, password)?;
    let account = confirm(desk, end_of(&recovery))?;
    Ok([recovery, secret, account])
}

/// How many accounts `desk` lists.
fn listed(desk: &mut Service<'_>) -> Result<usize, Failure> {
    match desk.handle(&Request::List(ListRequest::default()))? {
        Answer::Accounts(accounts, false) => Ok(accounts.len()),
        _ => panic!("no list"),
    }
}

fn start(desk: &mut Service<'_>, secret: &str) -> Result<(), Failure> {
    let request = StartRequest::default().with_secret(Text(secret));
    match desk.handle(&Request::Start(request))? {
        Answer::Opened { only_read } => {
            assert_eq!(only_read, desk.desk.check_writable().is_err());
            Ok(())
        }
        _ => panic!("not what a start answers"),
    }
}

/// Seals the disk again and answers the new secret of a server.
fn reseal(desk: &mut Service<'_>, code: &str, password: &str) -> Result<String, Failure> {
    let request = ResealRequest::default()
        .with_code(Text(code))
        .with_password(Text(password));
    match desk.handle(&Request::Reseal(request))? {
        Answer::Resealed(secret) => Ok(secret.expose().clone()),
        _ => panic!("not what a reseal answers"),
    }
}

fn state(desk: &mut Service<'_>) -> State {
    match desk.handle(&Request::Disk(DiskRequest::default())) {
        Ok(Answer::Disk { state, .. }) => state,
        _ => panic!("no state"),
    }
}

/// The keyboard layout `desk` says the disk records.
fn keyboard(desk: &mut Service<'_>) -> u16 {
    match desk.handle(&Request::Disk(DiskRequest::default())) {
        Ok(Answer::Disk { keyboard, .. }) => keyboard,
        _ => panic!("no state"),
    }
}

/// Whether Ana's account opens, or why not.
fn unlock(desk: &mut Service<'_>) -> Result<(), Failure> {
    let request = UnlockRequest::default()
        .with_name(Text("ana"))
        .with_password(Text(PASSWORD));
    desk.handle(&Request::Unlock(request)).map(drop)
}

/// Adds an account, which the owner's `proof` allows.
fn create(desk: &mut Service<'_>, name: &str, proof: &str) -> Result<(), Failure> {
    let request = CreateRequest::default()
        .with_name(Text(name))
        .with_proof(Text(proof));
    desk.handle(&Request::Create(request)).map(drop)
}

/// A machine Ana set up, and the recovery code of its disk.
fn ready() -> (World, String) {
    let world = World::default();
    let [recovery, ..] = setup(&mut world.boot(), "ana", PASSWORD).unwrap();
    (world, recovery)
}

/// Opens the disk of `world` on a new boot, and Ana's account.
fn opens(world: &World, password: &str) -> Result<(), Failure> {
    let mut desk = world.boot();
    start(&mut desk, password)?;
    unlock(&mut desk)
}

/// The revocation indexes the TPM holds, by handle.
fn revocations(world: &World) -> Vec<u32> {
    world.chip.borrow().revocations.keys().copied().collect()
}

/// The handle and the number of the index the disk's seal needs.
fn revocation(world: &World) -> (u32, u32) {
    let profile = world.disk.header().tpm_profile().unwrap();
    (profile.revocation_index, profile.revocation_number)
}

fn values(world: &World) -> (u64, u64) {
    world.chip.borrow().index.as_ref().unwrap().1
}

/// How many values of the release index the disk's seal opens to.
fn branches(world: &World) -> usize {
    let slot = world.disk.header().disk_slot().unwrap();
    slot.sealed().unwrap().branches.len()
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_disk_set_up_opens_with_its_password_on_every_boot() {
    let world = World::default();
    let mut desk = world.boot();
    assert_eq!(state(&mut desk), State::New);
    assert_eq!(listed(&mut desk), Err(NO_STORAGE));
    assert_eq!(start(&mut desk, PASSWORD), Err("bad request"));
    let [recovery, secret, account] = setup(&mut desk, "ana", PASSWORD).unwrap();
    assert!(!recovery.is_empty() && secret.is_empty() && !account.is_empty());
    assert_eq!(state(&mut desk), State::Open);
    assert_eq!(unlock(&mut desk), Ok(()));
    assert_eq!(setup(&mut desk, "eva", PASSWORD), Err("bad request"));
    assert!(world.told("users ok tpm=yes"));
    assert!(world.chip.borrow().capped);

    assert_eq!(world.disk.stored.get(), 0);
    for _ in 0..2 {
        let counted = world.chip.borrow().counter;
        let mut desk = world.boot();
        assert_eq!(state(&mut desk), State::Locked);
        assert_eq!(listed(&mut desk), Err(NO_STORAGE));
        assert_eq!(unlock(&mut desk), Err("starting"));
        assert_eq!(start(&mut desk, WRONG_PASSWORD), Err(WRONG));
        assert_eq!(state(&mut desk), State::Locked);
        assert!(!world.disk.serving.get());
        assert_eq!(start(&mut desk, PASSWORD), Ok(()));
        assert_eq!(listed(&mut desk), Ok(1));
        assert_eq!(state(&mut desk), State::Open);
        assert_eq!(unlock(&mut desk), Ok(()));
        assert_eq!(world.chip.borrow().counter, counted.unwrap().checked_add(1));
        assert!(world.chip.borrow().capped);
        assert!(world.disk.holds_no_memory());
        assert!(world.told("users secure boot key"));
        assert_eq!(world.disk.stored.get(), 1, "only the release seen");
        let seen = world.disk.header().release_seen().unwrap();
        assert_eq!((seen.key_list, seen.floor), (3, 5));
        assert_eq!((seen.index_key_list, seen.index_floor), (3, 5));
    }
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_disk_is_not_written_until_its_code_is_typed_back() {
    let world = World::default();
    let mut desk = world.boot();
    assert_eq!(confirm(&mut desk, ""), Err("bad request"));
    let [first, _] = make(&mut desk, "ana", PASSWORD).unwrap();
    let [code, _] = make(&mut desk, "ana", PASSWORD).unwrap();
    for wrong in ["", end_of(&first), &code[..9], &code] {
        assert_eq!(confirm(&mut desk, wrong), Err("wrong code"), "{wrong}");
    }
    assert_eq!(state(&mut desk), State::New);
    assert!(world.disk.copies.borrow().is_none());
    assert_eq!(unlock(&mut desk), Err("starting"));

    let mut desk = world.boot();
    assert_eq!(
        state(&mut desk),
        State::New,
        "the power went before the code"
    );
    assert_eq!(confirm(&mut desk, end_of(&code)), Err("bad request"));
    let [code, _] = make(&mut desk, "ana", PASSWORD).unwrap();
    let account = confirm(&mut desk, &end_of(&code).to_uppercase());
    assert!(!account.unwrap().is_empty());
    assert_eq!(unlock(&mut desk), Ok(()));
    assert_eq!(confirm(&mut desk, end_of(&code)), Err("bad request"));
    assert_eq!(start(&mut world.boot(), &code), Ok(()));
    assert_eq!(opens(&world, PASSWORD), Ok(()));
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_setup_that_is_refused_can_be_tried_again() {
    let world = World::default();
    let mut desk = world.boot();
    assert_eq!(setup(&mut desk, "../ana", PASSWORD), Err(records::BAD_NAME));
    assert_eq!(setup(&mut desk, "ana", "short"), Err("weak password"));
    let code = code_text(&[9; CODE]);
    let code = core::str::from_utf8(code.expose()).unwrap();
    assert_eq!(setup(&mut desk, "ana", code), Err("weak password"));
    assert_eq!(world.disk.refused.get(), 0);
    assert!(setup(&mut desk, "ana", PASSWORD).is_ok());
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_setup_the_tpm_fails_leaves_no_volume() {
    for call in [
        "random",
        "proved_primary",
        "define_revocation",
        "seal",
        "define_counter",
        "advance",
    ] {
        let world = World::default();
        world.fail(call, "gone");
        let mut desk = world.boot();
        assert_eq!(setup(&mut desk, "ana", PASSWORD), Err("gone"), "{call}");
        assert_eq!(state(&mut desk), State::Failed);
        assert_eq!(world.disk.refused.get(), 1);
        assert!(world.disk.copies.borrow().is_none());
        assert!(world.told("users unavailable reason=gone"));
        world.mend();
        assert!(setup(&mut world.boot(), "ana", PASSWORD).is_ok());
    }
    let world = World::default();
    world.kernel.enforced.set(None);
    let unknown = setup(&mut world.boot(), "ana", PASSWORD);
    assert_eq!(unknown, Err("release unknown"));
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_server_gets_a_secret_of_its_own_and_no_account() {
    let world = World::default();
    let [code, secret, account] = setup(&mut world.boot(), "", "").unwrap();
    assert!(account.is_empty());
    assert_eq!(start(&mut world.boot(), &secret), Ok(()));
    world.replace_tpm();
    let mut desk = world.boot();
    assert_eq!(start(&mut desk, &secret), Err("reseal"));
    let renewed = reseal(&mut desk, &code, "").unwrap();
    assert_ne!(renewed, secret);
    assert_eq!(start(&mut world.boot(), &secret), Err(WRONG));
    assert_eq!(start(&mut world.boot(), &renewed), Ok(()));
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_machine_without_a_tpm_opens_its_disk_by_password_alone() {
    let world = World::default();
    let [recovery, ..] = setup(&mut world.boot_without_tpm(), "ana", PASSWORD).unwrap();
    assert!(world.told("users ok tpm=no"));
    let mut desk = world.boot_without_tpm();
    assert_eq!(start(&mut desk, WRONG_PASSWORD), Err(WRONG));
    assert_eq!(start(&mut desk, PASSWORD), Ok(()));
    assert_eq!(unlock(&mut desk), Ok(()));
    assert_eq!(start(&mut world.boot_without_tpm(), &recovery), Ok(()));
    assert_eq!(world.chip.borrow().counter, None);

    let (world, _) = ready();
    let mut desk = world.boot_without_tpm();
    assert_eq!(start(&mut desk, PASSWORD), Err("tpm missing"));
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn the_recovery_code_opens_the_disk_but_not_the_accounts() {
    let (world, recovery) = ready();
    world.chip.borrow_mut().boot[0] = 9;
    let mut desk = world.boot();
    assert_eq!(start(&mut desk, PASSWORD), Err("tpm changed"));
    assert_eq!(
        reseal(&mut desk, &recovery, OTHER_PASSWORD),
        Err("tpm changed")
    );
    let counted = world.chip.borrow().counter;
    assert_eq!(start(&mut desk, &recovery), Ok(()));
    assert_eq!(state(&mut desk), State::Open);
    assert_eq!(unlock(&mut desk), Err("locked"));
    assert_eq!(world.chip.borrow().counter, counted);
    assert!(!world.told("users secure boot key"));

    world.chip.borrow_mut().boot[0] = 4;
    let mut desk = world.boot();
    assert_eq!(start(&mut desk, &recovery), Ok(()));
    assert_eq!(unlock(&mut desk), Err("opened by recovery code"));
    assert_eq!(opens(&world, PASSWORD), Ok(()));
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_boot_with_options_keeps_the_machine_secret() {
    let (world, recovery) = ready();
    for mode in [Ok(Mode::NoIommu), Err("boot options")] {
        world.chip.borrow_mut().mode = mode;
        let mut desk = world.boot();
        assert_eq!(start(&mut desk, PASSWORD), Err("boot options"));
        let code = reseal(&mut desk, &recovery, OTHER_PASSWORD);
        assert_eq!(code, Err("boot options"));
        assert_eq!(start(&mut desk, &recovery), Ok(()));
        assert_eq!(unlock(&mut desk), Err("boot options"));
    }
    world.chip.borrow_mut().mode = Ok(Mode::Strict);
    assert_eq!(opens(&world, PASSWORD), Ok(()));
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_new_tpm_takes_the_recovery_code_and_a_new_password() {
    let (world, recovery) = ready();
    world.replace_tpm();
    let mut desk = world.boot();
    assert_eq!(start(&mut desk, PASSWORD), Err("reseal"));
    assert_eq!(start(&mut desk, &recovery), Err("reseal"));
    for weak in ["short", &recovery] {
        assert_eq!(reseal(&mut desk, &recovery, weak), Err("weak password"));
    }
    let resealed = reseal(&mut desk, &recovery, OTHER_PASSWORD);
    assert_eq!(resealed, Ok(String::new()));
    assert_eq!(unlock(&mut desk), Err("tpm changed"));

    let mut desk = world.boot();
    assert_eq!(start(&mut desk, PASSWORD), Err(WRONG));
    assert_eq!(start(&mut desk, OTHER_PASSWORD), Ok(()));
    assert!(world.disk.holds_no_memory());
    assert_eq!(start(&mut world.boot(), &recovery), Ok(()));
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_wrong_code_seals_nothing_and_counts_as_an_attempt() {
    let (world, recovery) = ready();
    world.replace_tpm();
    let mut desk = world.boot();
    for _ in 0..attempts::FREE {
        let wrong = reseal(&mut desk, "not a code", OTHER_PASSWORD);
        assert_eq!(wrong, Err(WRONG));
        assert_eq!(state(&mut desk), State::Locked);
    }
    let waits = reseal(&mut desk, &recovery, OTHER_PASSWORD);
    assert_eq!(waits, Err("too many attempts, wait"));
    let ready = world
        .kernel
        .now
        .get()
        .checked_add(attempts::delay(attempts::FREE));
    world.kernel.now.set(ready.unwrap());
    assert!(reseal(&mut desk, &recovery, OTHER_PASSWORD).is_ok());
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn wrong_passwords_wait_on_the_disk_and_for_the_owner_alike() {
    let (world, recovery) = ready();
    let mut desk = world.boot();
    for _ in 0..attempts::FREE {
        assert_eq!(start(&mut desk, WRONG_PASSWORD), Err(WRONG));
    }
    let waits = Err("too many attempts, wait");
    assert_eq!(start(&mut desk, PASSWORD), waits);
    assert_eq!(state(&mut desk), State::Locked);
    let later = world
        .kernel
        .now
        .get()
        .checked_add(attempts::delay(attempts::FREE));
    world.kernel.now.set(later.unwrap());
    assert_eq!(start(&mut desk, PASSWORD), Ok(()));

    assert_eq!(create(&mut desk, "eva", PASSWORD), Ok(()));
    assert_eq!(create(&mut desk, "leo", &recovery), Ok(()));
    for _ in 0..attempts::FREE {
        assert_eq!(create(&mut desk, "mia", WRONG_PASSWORD), Err(WRONG));
    }
    assert_eq!(create(&mut desk, "mia", PASSWORD), waits);
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn an_update_raises_the_release_index_and_the_seal_follows() {
    let (world, _) = ready();
    assert_eq!((values(&world), branches(&world)), ((3, 5), 1));
    world.kernel.enforced.set(Some((4, 5)));
    assert_eq!(opens(&world, PASSWORD), Ok(()));
    assert_eq!((values(&world), branches(&world)), ((4, 5), 2));
    assert!(world.told("users release raised keys=4 floor=5"));
    world.fail("seal", "busy");
    assert_eq!(opens(&world, PASSWORD), Ok(()), "both values still open it");
    assert_eq!(branches(&world), 2);
    world.mend();
    assert_eq!(opens(&world, PASSWORD), Ok(()));
    assert_eq!((values(&world), branches(&world)), ((4, 5), 1));

    world.kernel.enforced.set(Some((3, 5)));
    assert_eq!(opens(&world, PASSWORD), Err(NEWER_SEEN));
    assert!(world.told("users unavailable reason=newer release seen"));
    world.kernel.enforced.set(None);
    assert_eq!(opens(&world, PASSWORD), Err(NEWER_SEEN));
    world.kernel.enforced.set(Some((4, 5)));
    assert_eq!(opens(&world, PASSWORD), Ok(()));
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_raise_that_fails_withholds_the_accounts_until_it_is_done() {
    for call in ["raise_release", "seal", "writer_release"] {
        let (world, _) = ready();
        world.kernel.enforced.set(Some((3, 6)));
        world.fail(call, "refused");
        assert_eq!(opens(&world, PASSWORD), Err(NOT_RAISED), "{call}");
        assert_eq!(values(&world), (3, 5));
        assert!(world.told("users release kept reason=refused"));
        assert!(world.told("release index lags"), "{call}");
        world.mend();

        world.kernel.enforced.set(Some((3, 5)));
        assert_eq!(opens(&world, PASSWORD), Err(NEWER_SEEN), "{call}");
        world.kernel.enforced.set(Some((3, 6)));
        assert_eq!(opens(&world, PASSWORD), Ok(()), "{call}");
        assert!(!world.told("release index lags"), "{call}");
        assert_eq!(values(&world), (3, 6));
    }
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_raise_seals_only_to_the_boot_the_header_records() {
    let (world, _) = ready();
    world.kernel.enforced.set(Some((4, 5)));
    world.chip.borrow_mut().forged = Some([5, 7, ROOT_KEY]);
    assert_eq!(opens(&world, PASSWORD), Err(NOT_RAISED));
    assert_eq!((values(&world), branches(&world)), ((3, 5), 1));
    assert!(world.told("users release kept reason=tampered"));
    world.chip.borrow_mut().forged = None;
    assert_eq!(opens(&world, PASSWORD), Ok(()));
    assert_eq!(values(&world), (4, 5));
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_raise_waits_for_a_disk_that_stores_the_header_it_needs() {
    let (world, _) = ready();
    world.kernel.enforced.set(Some((3, 6)));
    world.disk.worn.set(true);
    assert_eq!(opens(&world, PASSWORD), Err(NOT_RAISED));
    assert_eq!(values(&world), (3, 5));
    world.disk.worn.set(false);
    assert_eq!(opens(&world, PASSWORD), Ok(()));
    assert_eq!(values(&world), (3, 6));
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn an_index_above_what_the_loader_enforced_opens_no_account() {
    let (world, _) = ready();
    world.chip.borrow_mut().index.as_mut().unwrap().1 = (4, 5);
    let mut desk = world.boot();
    assert_eq!(start(&mut desk, PASSWORD), Err("reseal"));
    world.chip.borrow_mut().index.as_mut().unwrap().1 = (3, 5);
    world.kernel.enforced.set(Some((3, 4)));
    let mut desk = world.boot();
    assert_eq!(start(&mut desk, PASSWORD), Ok(()));
    assert!(unlock(&mut desk).is_err());
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn the_tpm_gets_the_lockout_auth_the_header_keeps() {
    let (world, _) = ready();
    let kept = world.chip.borrow().lockout;
    assert!(kept.is_some());
    assert!(world.told("users lockout set"));

    world.chip.borrow_mut().lockout = None;
    assert_eq!(opens(&world, PASSWORD), Ok(()));
    assert_eq!(world.chip.borrow().lockout, kept);

    world.chip.borrow_mut().lockout = None;
    world.fail("lockout_owned", "unreadable");
    assert_eq!(opens(&world, PASSWORD), Ok(()));
    assert_eq!(world.chip.borrow().lockout, None);
    assert!(world.told("users lockout open reason=unreadable"));
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_lockout_auth_is_set_only_once_the_disk_keeps_it() {
    let world = World::default();
    world.chip.borrow_mut().lockout = Some([9; SECRET]);
    setup(&mut world.boot(), "ana", PASSWORD).unwrap();
    assert!(world.told("users lockout open reason=held by another value"));
    assert_eq!(world.chip.borrow().lockout, Some([9; SECRET]));

    world.chip.borrow_mut().lockout = None;
    world.disk.worn.set(true);
    assert_eq!(opens(&world, PASSWORD), Ok(()));
    assert_eq!(world.chip.borrow().lockout, None);
    world.disk.worn.set(false);
    assert_eq!(opens(&world, PASSWORD), Ok(()));
    let taken = world.chip.borrow().lockout;
    assert!(taken.is_some());
    world.chip.borrow_mut().lockout = None;
    assert_eq!(opens(&world, PASSWORD), Ok(()));
    assert_eq!(world.chip.borrow().lockout, taken);
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_volume_out_of_step_with_the_boot_counter_opens_only_with_the_recovery_code() {
    let (world, recovery) = ready();
    let before = world.disk.epoch.get();
    assert_eq!(opens(&world, PASSWORD), Ok(()));
    let stored = world.disk.stored.get();
    for epoch in [before, before + 9] {
        world.disk.epoch.set(epoch);
        let mut desk = world.boot();
        assert_eq!(start(&mut desk, PASSWORD), Err("out of step"));
        for wrong in [PASSWORD, WRONG_PASSWORD] {
            assert_eq!(start(&mut desk, wrong), Err(WRONG));
            assert_eq!(state(&mut desk), State::OutOfStep);
        }
        assert_eq!(reseal(&mut desk, &recovery, PASSWORD), Err("bad request"));
        assert_eq!(unlock(&mut desk), Err("starting"));
        assert!(!world.disk.serving.get());
        assert_eq!(world.disk.epoch.get(), epoch);

        assert_eq!(start(&mut desk, &recovery), Ok(()));
        assert_eq!(state(&mut desk), State::Open);
        assert_eq!(unlock(&mut desk), Ok(()));
        assert_eq!(world.disk.epoch.get(), world.chip.borrow().counter.unwrap());
        assert_eq!(opens(&world, PASSWORD), Ok(()));
    }
    assert_eq!(world.disk.stored.get(), stored);

    for call in ["epoch", "advance"] {
        let (world, _) = ready();
        world.fail(call, "counter unreadable");
        let mut desk = world.boot();
        assert_eq!(start(&mut desk, PASSWORD), Err("counter unreadable"));
        assert_eq!(state(&mut desk), State::Failed);
        assert_eq!(world.disk.refused.get(), 1);
        assert!(!world.disk.serving.get());
    }
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn files_may_ask_to_adopt_the_counter_only_once() {
    let (world, recovery) = ready();
    world.disk.epoch.set(0);
    world.disk.insists.set(true);
    let mut desk = world.boot();
    assert_eq!(start(&mut desk, PASSWORD), Err("out of step"));
    assert_eq!(start(&mut desk, &recovery), Err("out of step"));
    assert_eq!(state(&mut desk), State::Failed);
    assert_eq!(world.disk.refused.get(), 1);
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_volume_out_of_step_that_was_sealed_again_waits_for_the_code_too() {
    let stale = || {
        let (world, recovery) = ready();
        world.disk.epoch.set(0);
        world.chip.borrow_mut().index.as_mut().unwrap().1 = (4, 5);
        (world, recovery)
    };
    let (world, recovery) = stale();
    let stored = world.disk.stored.get();
    let mut desk = world.boot();
    assert_eq!(start(&mut desk, PASSWORD), Err("reseal"));
    let refused = reseal(&mut desk, &recovery, OTHER_PASSWORD);
    assert_eq!(refused, Err("out of step"));
    assert_eq!(world.disk.stored.get(), stored);
    assert_eq!(start(&mut desk, OTHER_PASSWORD), Err(WRONG));
    assert_eq!(start(&mut desk, &recovery), Ok(()));
    assert_eq!(state(&mut desk), State::Open);
    assert_ne!(world.disk.stored.get(), stored);
    assert_eq!(world.disk.epoch.get(), world.chip.borrow().counter.unwrap());
    assert_eq!(start(&mut world.boot(), OTHER_PASSWORD), Ok(()));

    let (world, recovery) = stale();
    let mut desk = world.boot();
    assert_eq!(start(&mut desk, PASSWORD), Err("reseal"));
    assert_eq!(reseal(&mut desk, &recovery, ""), Err("out of step"));
    assert_eq!(start(&mut desk, &recovery), Err("bad request"));
    assert_eq!(reseal(&mut desk, &recovery, PASSWORD), Err("bad request"));
    assert_eq!(reseal(&mut desk, WRONG_PASSWORD, ""), Err(WRONG));
    let secret = reseal(&mut desk, &recovery, "").unwrap();
    assert_eq!(state(&mut desk), State::Open);
    assert_eq!(start(&mut world.boot(), &secret), Ok(()));
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_forged_header_does_not_choose_the_code_that_adopts_the_counter() {
    let (world, recovery) = ready();
    let code = [8; CODE];
    let forged_code = String::from_utf8(code_text(&code).expose().to_vec()).unwrap();
    let mut forged = world.disk.header();
    let ids: Vec<_> = forged.slots(Kind::Recovery).iter().map(Slot::id).collect();
    for id in ids {
        forged.remove_slot(id);
    }
    let random = [6; SLOT_RANDOM];
    let factor = Factor::random(&code, random.first_chunk().unwrap());
    let key = [9; KEY];
    forged
        .wrap_slot(&NewSlot::Recovery, &factor, &key, &random)
        .unwrap();
    world.disk.put(&forged, &key);
    world.disk.epoch.set(0);
    let mut desk = world.boot();
    assert_eq!(start(&mut desk, PASSWORD), Err("out of step"));
    assert_eq!(start(&mut desk, &forged_code), Err(WRONG));
    assert!(!world.disk.serving.get());
    assert_eq!(start(&mut desk, &recovery), Ok(()));
    assert_eq!(unlock(&mut desk), Ok(()));
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_volume_out_of_step_goes_on_with_what_the_open_left_to_do() {
    for worn in [false, true] {
        let (world, recovery) = ready();
        world.kernel.enforced.set(Some((3, 6)));
        world.disk.epoch.set(0);
        world.disk.worn.set(worn);
        let mut desk = world.boot();
        assert_eq!(start(&mut desk, PASSWORD), Err("out of step"));
        let held = |world: &World| world.chip.borrow().index.as_ref().unwrap().1;
        assert_eq!(held(&world), (3, 5));
        assert_eq!(start(&mut desk, &recovery), Ok(()));
        assert_eq!(held(&world), if worn { (3, 5) } else { (3, 6) });
        assert_eq!(unlock(&mut desk).is_ok(), !worn);
    }
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn files_that_ends_while_the_code_is_awaited_leaves_the_disk_closed() {
    let (world, recovery) = ready();
    world.disk.epoch.set(0);
    let mut desk = world.boot();
    assert_eq!(start(&mut desk, PASSWORD), Err("out of step"));
    world.disk.gone.set(true);
    assert_eq!(start(&mut desk, &recovery), Err(NO_STORAGE));
    assert_eq!(state(&mut desk), State::Failed);
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_counter_that_is_gone_is_made_again_only_by_a_reseal() {
    let (world, recovery) = ready();
    let lockout = world.chip.borrow().lockout;
    world.chip.borrow_mut().counter = None;
    let mut desk = world.boot();
    assert_eq!(start(&mut desk, WRONG_PASSWORD), Err(WRONG));
    assert_eq!(start(&mut desk, PASSWORD), Err("reseal"));
    assert_eq!(state(&mut desk), State::Locked);
    assert!(!world.disk.serving.get());
    assert!(reseal(&mut desk, &recovery, OTHER_PASSWORD).is_ok());
    assert_eq!(unlock(&mut desk), Ok(()));
    assert_eq!(world.disk.epoch.get(), world.chip.borrow().counter.unwrap());
    world.chip.borrow_mut().lockout = None;
    assert_eq!(opens(&world, OTHER_PASSWORD), Ok(()));
    assert_eq!(world.chip.borrow().lockout, lockout);

    world.chip.borrow_mut().counter = None;
    let (writer, _) = world.chip.borrow_mut().index.take().unwrap();
    let mut desk = world.boot();
    assert_eq!(start(&mut desk, OTHER_PASSWORD), Err("reseal"));
    assert!(reseal(&mut desk, &recovery, PASSWORD).is_ok());
    assert!(world.chip.borrow().counter.is_some());
    assert_ne!(world.chip.borrow().index.as_ref().unwrap().0, writer);
    assert_eq!(opens(&world, PASSWORD), Err("tpm changed"));
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_forged_header_does_not_choose_the_secret_a_reseal_keeps() {
    let (world, recovery) = ready();
    let mut unsealed = world.disk.header();
    unsealed.remove_password_slots();
    world.disk.put(&unsealed, &[9; KEY]);
    world.chip.borrow_mut().counter = None;
    let mut desk = world.boot();
    assert_eq!(start(&mut desk, PASSWORD), Err(WRONG));
    assert_eq!(start(&mut desk, &recovery), Err("reseal"));
    assert!(reseal(&mut desk, &recovery, PASSWORD).is_ok());
    assert_ne!(desk.machine().unwrap().expose(), &[0; SECRET]);
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_forged_header_does_not_keep_a_lost_counter_from_being_replaced() {
    let (world, recovery) = ready();
    let mut forged = world.disk.header();
    forged.remove_record(RecordKind::Boot);
    world.disk.put(&forged, &[9; KEY]);
    world.chip.borrow_mut().counter = None;
    let mut desk = resealed(&world, &recovery).unwrap();
    assert_eq!(unlock(&mut desk), Ok(()));
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_reseal_that_does_not_fit_leaves_the_counter_as_it_is() {
    let (world, recovery) = ready();
    let mut full = world.disk.header();
    full.remove_record(RecordKind::LockoutAuth);
    let key = world.disk.key();
    let free = MAX_HEADER.checked_sub(world.disk.put(&full, &key)).unwrap();
    let mut blob = full.record(RecordKind::WriterKey, 0).unwrap().to_vec();
    blob.extend(vec![0; free]);
    full.set_record(RecordKind::WriterKey, 0, blob);
    assert_eq!(world.disk.put(&full, &key), MAX_HEADER);

    let mut chip = world.chip.borrow_mut();
    (chip.counter, chip.lockout) = (None, None);
    drop(chip);
    assert_eq!(resealed(&world, &recovery).err(), Some("too large"));
    assert_eq!(world.chip.borrow().counter, Some(0));
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_missing_counter_is_not_replaced_when_the_disk_may_not_be_sealed_again() {
    let (world, _) = ready();
    assert_eq!(opens(&world, PASSWORD), Ok(()));
    world.chip.borrow_mut().counter = None;
    world.fail("define_counter", "counter refused");
    assert_eq!(opens(&world, PASSWORD), Err("counter replaced"));
    assert_eq!(world.disk.refused.get(), 1);
    world.mend();

    world.kernel.enforced.set(Some((1, 1)));
    let mut desk = world.boot();
    assert_eq!(start(&mut desk, PASSWORD), Err("counter replaced"));
    assert_eq!(state(&mut desk), State::Failed);
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_reseal_cut_before_the_new_counter_moved_is_done_again() {
    let (world, recovery) = ready();
    index_at(&world, (4, 5));
    world.kernel.enforced.set(Some((4, 5)));
    world.chip.borrow_mut().counter = None;
    world.fail("advance", "cut");
    assert_eq!(resealed(&world, &recovery).err(), Some("cut"));
    assert_eq!(world.chip.borrow().counter, Some(0));
    world.mend();
    assert!(resealed(&world, &recovery).is_ok());
    assert_eq!(start(&mut world.boot(), PASSWORD), Ok(()));
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_failure_the_tpm_may_get_over_leaves_the_disk_locked() {
    let (world, _) = ready();
    let mut desk = world.boot();
    world.fail("release", "busy");
    assert_eq!(start(&mut desk, PASSWORD), Err("busy"));
    assert_eq!(state(&mut desk), State::Locked);
    world.mend();
    assert_eq!(start(&mut desk, PASSWORD), Ok(()));
    assert_eq!(unlock(&mut desk), Ok(()));

    world.fail("cap", "not capped");
    assert_eq!(opens(&world, PASSWORD), Err("not capped"));
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_damaged_header_opens_nothing() {
    let (world, _) = ready();
    for copy in world.disk.copies.borrow_mut().as_mut().unwrap() {
        copy.truncate(100);
    }
    let mut desk = world.boot();
    assert_eq!(state(&mut desk), State::Failed);
    assert_eq!(world.disk.refused.get(), 1);
    assert_eq!(start(&mut desk, PASSWORD), Err("bad request"));
    assert_eq!(unlock(&mut desk), Err("tampered"));
}

#[test]
fn only_a_volume_is_asked_for_first() {
    let world = World::default();
    let advance = volume::AdvanceRequest::default();
    world.disk.ask(&volume::Request::Advance(advance));
    let mut desk = world.begin(None);
    assert_eq!(state(&mut desk), State::Failed);
    assert_eq!(world.disk.refused.get(), 1);
    assert!(world.told("users unavailable reason=no storage"));

    world.disk.sent.borrow_mut().clear();
    assert_eq!(state(&mut world.begin(None)), State::Failed);
    let new = volume::NewRequest::default().with_partition(PARTITION);
    world.disk.ask(&volume::Request::New(new));
    assert_eq!(state(&mut world.begin(None)), State::New);
}

#[test]
fn a_tpm_that_does_not_start_makes_no_disk() {
    let world = World::default();
    world.fail("startup", "tpm silent");
    let mut desk = world.boot();
    assert_eq!(state(&mut desk), State::Failed);
    assert_eq!(world.disk.refused.get(), 1);
    assert!(world.told("users unavailable reason=tpm silent"));
    assert_eq!(setup(&mut desk, "ana", PASSWORD), Err("bad request"));
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_disk_whose_tpm_does_not_start_opens_by_its_recovery_code_alone() {
    let (world, recovery) = ready();
    let header = world.disk.header().clone();
    world.fail("startup", "tpm silent");
    let mut desk = world.boot();
    assert!(world.told("users tpm not started reason=tpm silent"));
    assert_eq!(state(&mut desk), State::Locked);
    assert_eq!(start(&mut desk, PASSWORD), Err(NOT_STARTED));
    assert_eq!(
        start(
            &mut desk,
            shown(code_text(&[7; CODE]).expose()).unwrap().expose()
        ),
        Err(WRONG)
    );
    assert_eq!(reseal(&mut desk, &recovery, PASSWORD), Err(NOT_STARTED));
    assert_eq!(start(&mut desk, &recovery), Ok(()));
    assert_eq!(state(&mut desk), State::Open);
    assert_eq!(unlock(&mut desk), Err("opened by recovery code"));
    assert_eq!(world.disk.header(), header);
    world.mend();
    assert_eq!(opens(&world, PASSWORD), Ok(()));
}

/// Moves the index of `world` on, as another release did, so that this boot
/// may seal its disk again.
fn index_at(world: &World, values: (u64, u64)) {
    world.chip.borrow_mut().index.as_mut().unwrap().1 = values;
}

/// Seals the disk of `world` again on a new boot and answers its desk.
fn resealed<'w>(world: &'w World, code: &str) -> Result<Service<'w>, Failure> {
    let mut desk = world.boot();
    assert_eq!(start(&mut desk, PASSWORD), Err("reseal"));
    reseal(&mut desk, code, PASSWORD).map(|_| desk)
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_reseal_on_the_same_tpm_keeps_the_index_and_its_key() {
    let (world, recovery) = ready();
    let writer = world.chip.borrow().index.as_ref().unwrap().0.clone();
    index_at(&world, (4, 5));
    let mut desk = resealed(&world, &recovery).unwrap();
    assert_eq!(unlock(&mut desk), Err(NOT_RAISED));

    index_at(&world, (4, 6));
    world.kernel.enforced.set(Some((4, 6)));
    let mut desk = resealed(&world, &recovery).unwrap();
    assert_eq!(unlock(&mut desk), Err("tpm changed"));
    assert_eq!(world.chip.borrow().index.as_ref().unwrap().0, writer);
    assert_eq!(world.chip.borrow().keys.len(), 1);
    let lockout = world.disk.header();
    assert_eq!(lockout.record(RecordKind::LockoutAuth, 0), None);
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_busy_tpm_fails_a_reseal_and_loses_nothing() {
    for call in [
        "writer_release",
        "revocation_is_taken",
        "define_revocation",
        "seal",
        "epoch",
    ] {
        let (world, recovery) = ready();
        let kept = world.chip.borrow().index.clone();
        let counted = world.chip.borrow().counter;
        world.kernel.enforced.set(Some((4, 5)));
        index_at(&world, (4, 5));
        world.fail(call, "busy");
        assert_eq!(resealed(&world, &recovery).err(), Some("busy"), "{call}");
        assert_eq!(world.disk.refused.get(), 1);
        assert_eq!(
            world.chip.borrow().index.as_ref().unwrap().0,
            kept.unwrap().0
        );
        assert_eq!(world.chip.borrow().counter, counted);
        world.mend();
        assert!(resealed(&world, &recovery).is_ok(), "{call}");
    }
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn an_older_release_seals_nothing_again() {
    let (world, recovery) = ready();
    assert_eq!(opens(&world, PASSWORD), Ok(()));
    world.kernel.enforced.set(Some((3, 4)));
    index_at(&world, (9, 9));
    let mut desk = world.boot();
    assert_eq!(start(&mut desk, PASSWORD), Err("reseal"));
    let code = reseal(&mut desk, &recovery, PASSWORD);
    assert_eq!(code, Err(NEWER_SEEN));
    assert_eq!(state(&mut desk), State::Locked);
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_reseal_checks_the_boot_and_mode_the_header_proves() {
    let (world, recovery) = ready();
    world.replace_tpm();
    let mut desk = world.boot();
    for (boot, mode) in [([4, 9], Mode::Strict), ([4, 7], Mode::NoIommu)] {
        world.chip.borrow_mut().boot = boot;
        world.chip.borrow_mut().mode = Ok(mode);
        let code = reseal(&mut desk, &recovery, PASSWORD);
        assert_eq!(code, Err("tampered"));
        assert_eq!(state(&mut desk), State::Locked);
    }
    world.chip.borrow_mut().mode = Ok(Mode::Strict);
    assert!(reseal(&mut desk, &recovery, PASSWORD).is_ok());
}

/// A machine that staged its Secure Boot key and now runs under it.
fn enrolled() -> (World, String) {
    let world = World::default();
    world.kernel.secure_boot.set(Some(0));
    let [recovery, ..] = setup(&mut world.boot(), "ana", PASSWORD).unwrap();
    assert!(world.told("users secure boot staged generation=0"));
    assert!(world.disk.certifies(1));
    assert_eq!(world.chip.borrow().keys, [world.disk.signing_auth()]);
    world.kernel.secure_boot.set(Some(1));
    world.chip.borrow_mut().boot[1] = 8;
    world.chip.borrow_mut().enrolled = Some(1);
    (world, recovery)
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn the_first_boot_under_the_own_key_seals_the_disk_again() {
    let (world, recovery) = enrolled();
    assert!(resealed(&world, &recovery).is_ok());
    assert!(world.told("users secure boot on own key"));
    assert_eq!(world.chip.borrow().keys.len(), 1);
    assert_eq!(start(&mut world.boot(), PASSWORD), Ok(()));

    let (world, _) = enrolled();
    world.chip.borrow_mut().enrolled = Some(2);
    assert_eq!(start(&mut world.boot(), PASSWORD), Err("tpm changed"));
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn staged_keys_the_machine_did_not_stage_seal_nothing() {
    let (world, recovery) = enrolled();
    forge(&world);
    let mut desk = world.boot();
    assert_eq!(start(&mut desk, PASSWORD), Err("reseal"));
    let code = reseal(&mut desk, &recovery, PASSWORD);
    assert_eq!(code, Err("tampered"));
}

/// Stages what `world` did under a key the machine does not have.
fn forge(world: &World) {
    use adkos_secure_boot::staging::{self, Kind};
    let mut staging = world.kernel.staging.borrow_mut();
    let len = staging.len() as u64;
    let copy = |offset: u64| {
        let from = usize::try_from(offset).unwrap();
        <[u8; staging::SECTOR]>::try_from(&staging[from..][..staging::SECTOR]).unwrap()
    };
    let [first, second] = staging::COPY_OFFSETS.map(copy);
    let header = staging::newest([&first, &second], len).unwrap();
    let payloads: Vec<_> = [Kind::Database, Kind::KeyExchangeKey, Kind::PlatformKey]
        .into_iter()
        .map(|kind| {
            let entry = header.entry(kind).unwrap();
            let from = usize::try_from(entry.offset).unwrap();
            let len = usize::try_from(entry.len).unwrap();
            (kind, staging[from..][..len].to_vec())
        })
        .collect();
    let payloads: Vec<_> = payloads
        .iter()
        .map(|(kind, bytes)| (*kind, &bytes[..]))
        .collect();
    let forged = staging::stage(Some(&header), len, &payloads, &[9; 64]).unwrap();
    for (entry, (_, payload)) in forged.entries.iter().zip(&payloads) {
        let from = usize::try_from(entry.offset).unwrap();
        staging[from..][..payload.len()].copy_from_slice(payload);
    }
    let from = usize::try_from(forged.header_offset).unwrap();
    staging[from..][..forged.header.len()].copy_from_slice(&forged.header);
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_damaged_copy_of_the_header_is_repaired_first() {
    for damaged in [0, 1] {
        let (world, _) = ready();
        world.disk.copies.borrow_mut().as_mut().unwrap()[damaged].truncate(100);
        world.disk.cut.set(true);
        assert_eq!(opens(&world, PASSWORD), Ok(()));
        assert_eq!(world.disk.whole(), [true; 2]);
    }
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn memory_no_one_took_is_closed_again() {
    let world = World::default();
    let mut desk = world.boot();
    world.disk.gone.set(true);
    assert_eq!(setup(&mut desk, "ana", PASSWORD), Err(NO_STORAGE));
    assert!(world.disk.holds_no_memory());

    let (world, recovery) = ready();
    world.replace_tpm();
    world.disk.with_the_key.set(WithTheKey::Leaves);
    assert_eq!(resealed(&world, &recovery).err(), Some(NO_STORAGE));
    assert!(world.disk.gone.get());
    assert!(world.disk.holds_no_memory());
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn nothing_is_sealed_again_until_files_asks_for_it() {
    let (world, recovery) = ready();
    world.replace_tpm();
    world.disk.with_the_key.set(WithTheKey::Advances);
    let held = held_by_the_tpm(&world);
    let mut desk = world.boot();
    let refused = reseal(&mut desk, &recovery, PASSWORD);
    assert_eq!(refused, Err(NO_STORAGE));
    assert_eq!(state(&mut desk), State::Failed);
    assert_eq!(world.disk.refused.get(), 1);
    assert_eq!(held_by_the_tpm(&world), held);
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_reseal_goes_over_the_damaged_copy_of_the_header_first() {
    for damaged in [0, 1] {
        let (world, recovery) = ready();
        world.replace_tpm();
        world.disk.copies.borrow_mut().as_mut().unwrap()[damaged].truncate(100);
        world.disk.cut.set(true);
        assert_eq!(resealed(&world, &recovery).err(), None);
        assert_eq!(world.disk.whole(), [true; 2]);
    }
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_header_with_no_memory_to_lend_is_refused() {
    let world = World::default();
    let mut desk = world.boot();
    world.disk.full.set(true);
    assert_eq!(setup(&mut desk, "ana", PASSWORD), Err(records::NO_MEMORY));
    assert_eq!(world.disk.refused.get(), 1);

    let (world, recovery) = ready();
    world.replace_tpm();
    let mut desk = world.boot();
    world.disk.full.set(true);
    let code = reseal(&mut desk, &recovery, PASSWORD);
    assert_eq!(code, Err(records::NO_MEMORY));
    assert_eq!(world.disk.refused.get(), 1);
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_server_secret_on_a_changed_machine_is_taken_for_a_wrong_code() {
    let world = World::default();
    let [_, secret, _] = setup(&mut world.boot(), "", "").unwrap();
    world.chip.borrow_mut().boot[0] = 9;
    let mut desk = world.boot();
    assert_eq!(start(&mut desk, &secret), Err(WRONG));
    assert_eq!(start(&mut desk, PASSWORD), Err("tpm changed"));
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_disk_without_a_seal_does_not_open_beside_a_tpm() {
    let world = World::default();
    setup(&mut world.boot_without_tpm(), "ana", PASSWORD).unwrap();
    let mut desk = world.boot();
    assert_eq!(start(&mut desk, PASSWORD), Err("counter unreadable"));
    assert_eq!(state(&mut desk), State::Failed);
    world.fail("startup", "tpm silent");
    assert_eq!(state(&mut world.boot()), State::Failed);
    assert!(world.told("users unavailable reason=tpm silent"));
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn the_counter_of_another_disk_is_adopted_with_its_tpm() {
    let (world, recovery) = ready();
    world.replace_tpm();
    world.chip.borrow_mut().counter = Some(700);
    let mut desk = world.boot();
    assert!(reseal(&mut desk, &recovery, OTHER_PASSWORD).is_ok());
    assert!(world.chip.borrow().counter > Some(700));
    assert_eq!(start(&mut world.boot(), OTHER_PASSWORD), Ok(()));
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn an_older_release_leaves_the_lockout_as_it_is() {
    let world = World::default();
    world.chip.borrow_mut().lockout = Some([9; SECRET]);
    setup(&mut world.boot(), "ana", PASSWORD).unwrap();
    assert_eq!(opens(&world, PASSWORD), Ok(()));
    world.chip.borrow_mut().lockout = None;
    world.kernel.enforced.set(Some((3, 4)));
    let stored = world.disk.stored.get();
    assert_eq!(opens(&world, PASSWORD), Err(NEWER_SEEN));
    assert_eq!(world.chip.borrow().lockout, None);
    assert_eq!(world.disk.stored.get(), stored);
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn every_seal_has_a_salt_of_its_own() {
    let (world, recovery) = ready();
    let salt = || *world.disk.header().disk_slot().unwrap().salt();
    let first = salt();
    world.replace_tpm();
    let mut desk = world.boot();
    assert!(reseal(&mut desk, &recovery, PASSWORD).is_ok());
    assert_ne!(salt(), first);
}

/// Seals the disk again because its boot counter is gone.
fn reseal_after_a_lost_counter(world: &World, code: &str, before: &str, after: &str) {
    world.chip.borrow_mut().counter = None;
    let mut desk = world.boot();
    assert_eq!(start(&mut desk, before), Err("reseal"));
    assert!(reseal(&mut desk, code, after).is_ok());
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_reseal_revokes_every_older_copy_of_the_header() {
    let (world, recovery) = ready();
    assert_eq!(opens(&world, PASSWORD), Ok(()));
    let mut older = vec![(revocation(&world), world.disk.copies.borrow().clone())];
    for before in [PASSWORD, OTHER_PASSWORD, OTHER_PASSWORD] {
        reseal_after_a_lost_counter(&world, &recovery, before, OTHER_PASSWORD);
        let (handle, number) = revocation(&world);
        assert_eq!(revocations(&world), [handle]);
        for ((_, revoked), copies) in &older {
            assert_ne!(*revoked, number);
            let current = world.disk.copies.replace(copies.clone());
            assert_eq!(start(&mut world.boot(), before), Err("reseal"));
            world.disk.copies.replace(current);
        }
        older.push((revocation(&world), world.disk.copies.borrow().clone()));
    }
    assert_eq!(opens(&world, OTHER_PASSWORD), Ok(()));
}

/// The revocation indexes, the objects, the keys, the release index and the
/// boot counter of the TPM.
type HeldByTheTpm = (Vec<u32>, [usize; 2], Option<(u64, u64)>, Option<u64>);

fn held_by_the_tpm(world: &World) -> HeldByTheTpm {
    let chip = world.chip.borrow();
    let index = chip.index.as_ref().map(|(_, values)| *values);
    (
        revocations(world),
        [chip.objects.len(), chip.keys.len()],
        index,
        chip.counter,
    )
}

/// Puts the header of a disk made before its seals needed a revocation index
/// in place of the one `world` has.
fn name_no_index(world: &World) {
    let mut before = world.disk.header();
    let mut profile = before.tpm_profile().unwrap();
    (profile.revocation_index, profile.revocation_number) = (0, 0);
    before.set_record(RecordKind::TpmProfile, 0, profile.encode().unwrap());
    let key = world.disk.key();
    world.disk.put(&before, &key);
    world.disk.put(&before, &key);
    world.chip.borrow_mut().revocations.clear();
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn sealing_an_older_header_again_changes_nothing_in_the_tpm() {
    for (reseals, named) in [(1, true), (2, true), (1, false), (2, false)] {
        let (world, recovery) = ready();
        if !named {
            name_no_index(&world);
        }
        let older = world.disk.copies.borrow().clone();
        for _ in 0..reseals {
            reseal_after_a_lost_counter(&world, &recovery, PASSWORD, PASSWORD);
        }
        let used = revocation(&world);
        let current = world.disk.copies.replace(older);
        let held = held_by_the_tpm(&world);
        assert_eq!(resealed(&world, &recovery).err(), Some(NO_STORAGE));
        assert_eq!(held_by_the_tpm(&world), held);
        world.disk.copies.replace(current);
        let accounts = if named { Ok(()) } else { Err("tpm changed") };
        assert_eq!(opens(&world, PASSWORD), accounts);
        assert_eq!(revocations(&world), [used.0]);
    }
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_reseal_that_fails_twice_leaves_the_old_seal_open() {
    let (world, recovery) = ready();
    index_at(&world, (4, 5));
    world.fail("seal", "cut");
    for _ in 0..3 {
        assert_eq!(resealed(&world, &recovery).err(), Some("cut"));
        assert_eq!(revocations(&world), HANDLES);
    }
    world.mend();
    index_at(&world, (3, 5));
    assert_eq!(opens(&world, PASSWORD), Ok(()));
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn two_seals_from_the_same_header_need_different_indexes() {
    let (world, recovery) = ready();
    let first = world.disk.copies.borrow().clone();
    reseal_after_a_lost_counter(&world, &recovery, PASSWORD, OTHER_PASSWORD);
    let second = world.disk.copies.replace(first);
    world.disk.lowest.set(0);
    reseal_after_a_lost_counter(&world, &recovery, PASSWORD, PASSWORD);
    world.disk.copies.replace(second);
    assert_eq!(start(&mut world.boot(), OTHER_PASSWORD), Err("reseal"));
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn an_old_index_is_deleted_on_the_next_boot_that_can() {
    let (world, recovery) = ready();
    world.chip.borrow_mut().counter = None;
    world.fail("remove_revocation", "gone");
    assert!(resealed(&world, &recovery).is_ok());
    assert!(world.told("users warning replaced seals may still open reason=gone"));
    assert_eq!(revocations(&world), HANDLES);
    world.mend();
    assert_eq!(start(&mut world.boot(), &recovery), Ok(()));
    assert_eq!(revocations(&world), HANDLES, "the volume was not accepted");
    assert_eq!(opens(&world, PASSWORD), Ok(()));
    assert_eq!(revocations(&world), [HANDLES[1]]);
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_seal_without_its_index_is_made_again_with_the_recovery_code() {
    let (world, recovery) = ready();
    world.chip.borrow_mut().revocations.clear();
    let mut desk = world.boot();
    assert_eq!(start(&mut desk, PASSWORD), Err("reseal"));
    assert!(reseal(&mut desk, &recovery, PASSWORD).is_ok());
    assert_eq!(revocation(&world).0, HANDLES[1]);

    let (world, recovery) = ready();
    name_no_index(&world);
    assert!(resealed(&world, &recovery).is_ok());
    assert_ne!(revocation(&world).1, 0);
    assert_eq!(start(&mut world.boot(), PASSWORD), Ok(()));
}
