mod world;

use adkos_vault::attempts;
use adkos_wire::Text;

use super::release::NEWER_SEEN;
use super::*;
use crate::account::{
    CreateRequest, Disk as State, DiskRequest, ResealRequest, SetupRequest, StartRequest,
    UnlockRequest,
};
use world::{PARTITION, World};

const PASSWORD: &str = "correct horse 1";
const OTHER_PASSWORD: &str = "battery staple 2";
const WRONG_PASSWORD: &str = "wrong horse 3";

type Service<'w> = VolumeDesk<&'w world::Disk, &'w world::Kernel, &'w world::Chips>;

fn setup(desk: &mut Service<'_>, name: &str, password: &str) -> Result<[String; 3], Failure> {
    let request = SetupRequest::default()
        .with_name(Text(name))
        .with_password(Text(password));
    match desk.handle(&Request::Setup(request))? {
        Answer::Setup {
            recovery,
            secret,
            account,
        } => Ok([recovery, secret, account].map(|text| text.expose().clone())),
        _ => panic!("not what a setup answers"),
    }
}

fn start(desk: &mut Service<'_>, secret: &str) -> Result<(), Failure> {
    let request = StartRequest::default().with_secret(Text(secret));
    match desk.handle(&Request::Start(request))? {
        Answer::Done => Ok(()),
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
        Ok(Answer::Disk(state)) => state,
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
    assert_eq!(start(&mut desk, PASSWORD), Err("bad request"));
    let [recovery, secret, account] = setup(&mut desk, "ana", PASSWORD).unwrap();
    assert!(!recovery.is_empty() && secret.is_empty() && !account.is_empty());
    assert_eq!(state(&mut desk), State::Open);
    assert_eq!(unlock(&mut desk), Ok(()));
    assert_eq!(setup(&mut desk, "eva", PASSWORD), Err("bad request"));
    assert!(world.told("users ok tpm=yes"));
    assert!(world.chip.borrow().capped);

    for _ in 0..2 {
        let counted = world.chip.borrow().counter;
        let mut desk = world.boot();
        assert_eq!(state(&mut desk), State::Locked);
        assert_eq!(unlock(&mut desk), Err("starting"));
        assert_eq!(start(&mut desk, WRONG_PASSWORD), Err(WRONG));
        assert_eq!(state(&mut desk), State::Locked);
        assert!(!world.disk.serving.get());
        assert_eq!(start(&mut desk, PASSWORD), Ok(()));
        assert_eq!(state(&mut desk), State::Open);
        assert_eq!(unlock(&mut desk), Ok(()));
        assert_eq!(world.chip.borrow().counter, counted.unwrap().checked_add(1));
        assert!(world.chip.borrow().capped);
        assert!(world.disk.holds_no_memory());
        assert!(world.told("users secure boot key"));
    }
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_setup_that_is_refused_can_be_tried_again() {
    let world = World::default();
    let mut desk = world.boot();
    assert_eq!(setup(&mut desk, "../ana", PASSWORD), Err(records::BAD_NAME));
    assert_eq!(setup(&mut desk, "ana", "short"), Err("weak password"));
    assert_eq!(world.disk.refused.get(), 0);
    assert!(setup(&mut desk, "ana", PASSWORD).is_ok());
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_setup_the_tpm_fails_leaves_no_volume() {
    for call in ["random", "proved_primary", "seal", "create_counter"] {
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
        Err("bad request")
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
        assert_eq!(code, Err("bad request"));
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
    assert_eq!(reseal(&mut desk, &recovery, "short"), Err("weak password"));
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
        world.mend();

        world.kernel.enforced.set(Some((3, 5)));
        assert_eq!(opens(&world, PASSWORD), Err(NEWER_SEEN), "{call}");
        world.kernel.enforced.set(Some((3, 6)));
        assert_eq!(opens(&world, PASSWORD), Ok(()), "{call}");
        assert_eq!(values(&world), (3, 6));
    }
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
fn a_volume_out_of_step_with_the_boot_counter_is_not_opened() {
    let (world, _) = ready();
    let before = world.disk.epoch.get();
    assert_eq!(opens(&world, PASSWORD), Ok(()));
    world.disk.epoch.set(before);
    let mut desk = world.boot();
    assert_eq!(start(&mut desk, PASSWORD), Err(NO_STORAGE));
    assert_eq!(state(&mut desk), State::Failed);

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
fn a_counter_that_is_gone_is_made_again_only_by_a_reseal() {
    let (world, recovery) = ready();
    world.chip.borrow_mut().counter = None;
    let mut desk = world.boot();
    assert_eq!(start(&mut desk, PASSWORD), Err("counter replaced"));

    let (writer, _) = world.chip.borrow_mut().index.take().unwrap();
    let mut desk = world.boot();
    assert_eq!(start(&mut desk, PASSWORD), Err("reseal"));
    assert!(reseal(&mut desk, &recovery, OTHER_PASSWORD).is_ok());
    assert!(world.chip.borrow().counter.is_some());
    assert_ne!(world.chip.borrow().index.as_ref().unwrap().0, writer);
    assert_eq!(start(&mut world.boot(), OTHER_PASSWORD), Ok(()));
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
    let mut desk = world.begin(Ok(None));
    assert_eq!(state(&mut desk), State::Failed);
    assert_eq!(world.disk.refused.get(), 1);
    assert!(world.told("users unavailable reason=no storage"));

    world.disk.sent.borrow_mut().clear();
    assert_eq!(state(&mut world.begin(Ok(None))), State::Failed);
    let new = volume::NewRequest::default().with_partition(PARTITION);
    world.disk.ask(&volume::Request::New(new));
    assert_eq!(state(&mut world.begin(Ok(None))), State::New);
}

#[test]
fn a_tpm_that_does_not_start_leaves_the_disk_closed() {
    let world = World::default();
    let mut desk = world.start(Err("tpm silent"));
    assert_eq!(state(&mut desk), State::Failed);
    assert!(world.told("users unavailable reason=tpm silent"));
    world.fail("startup", "startup");
    let mut desk = world.boot();
    assert_eq!(state(&mut desk), State::Failed);
    assert_eq!(setup(&mut desk, "ana", PASSWORD), Err("bad request"));
}
