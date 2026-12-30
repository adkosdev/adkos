use super::*;
use crate::account_desk::ONLY_READ;
use adkos_protocols::account::{GetRequest, SetRequest};
use adkos_wire::Text;

/// What the TPM keeps that a boot may change.
fn kept_by_the_tpm(world: &World) -> (Option<u64>, (u64, u64), Vec<u32>) {
    let counter = world.chip.borrow().counter;
    (counter, values(world), revocations(world))
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_volume_that_cannot_record_the_counter_is_only_read_with_the_recovery_code() {
    let (world, recovery) = ready();
    world.disk.unwritable.set(true);
    let (epoch, tpm) = (world.disk.epoch.get(), kept_by_the_tpm(&world));
    let mut desk = world.boot();
    assert_eq!(start(&mut desk, PASSWORD), Err(ONLY_READ));
    for wrong in [PASSWORD, WRONG_PASSWORD] {
        assert_eq!(start(&mut desk, wrong), Err(WRONG));
        assert_eq!(state(&mut desk), State::OnlyRead);
    }
    assert_eq!(reseal(&mut desk, &recovery, PASSWORD), Err("bad request"));
    assert!(!world.disk.serving.get());
    assert!(!world.chip.borrow().capped);

    assert_eq!(start(&mut desk, &recovery), Ok(()));
    assert_eq!(state(&mut desk), State::Open);
    assert!(world.disk.serving.get() && world.chip.borrow().capped);
    assert_eq!(unlock(&mut desk), Ok(()));
    assert_eq!(create(&mut desk, "eva", PASSWORD), Err(ONLY_READ));
    let renewed = desk.renew_disk(PASSWORD, OTHER_PASSWORD).map(drop);
    assert_eq!(renewed, Err(ONLY_READ));
    let code = desk.new_disk_code(&recovery).map(drop);
    assert_eq!(code, Err(ONLY_READ));
    assert_eq!(desk.next_anchor_check(), crate::FOREVER);
    assert_eq!(world.disk.epoch.get(), epoch);
    assert_eq!(kept_by_the_tpm(&world), tpm);

    world.disk.unwritable.set(false);
    assert_eq!(opens(&world, PASSWORD), Ok(()));
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn an_older_volume_only_read_needs_the_code_for_each() {
    let (world, recovery) = ready();
    world.disk.epoch.set(0);
    world.disk.unwritable.set(true);
    let tpm = kept_by_the_tpm(&world);
    let mut desk = world.boot();
    assert_eq!(start(&mut desk, PASSWORD), Err("out of step"));
    assert_eq!(start(&mut desk, &recovery), Err(ONLY_READ));
    assert!(!world.disk.serving.get());
    assert_eq!(start(&mut desk, &recovery), Ok(()));
    assert_eq!(unlock(&mut desk), Ok(()));
    assert_eq!(kept_by_the_tpm(&world), tpm);
    assert_eq!(start(&mut world.boot(), PASSWORD), Err("out of step"));
}

/// A release that raises the values the loader enforces opens the volume too,
/// and raises nothing, whether or not the disk took the header it needs, so it
/// opens no account.
#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn an_update_raises_nothing_over_a_volume_only_read() {
    for worn in [false, true] {
        let (world, recovery) = ready();
        world.kernel.enforced.set(Some((3, 6)));
        world.disk.unwritable.set(true);
        world.disk.worn.set(worn);
        let mut desk = world.boot();
        assert_eq!(start(&mut desk, PASSWORD), Err(ONLY_READ));
        assert_eq!(start(&mut desk, &recovery), Ok(()));
        assert_eq!(values(&world), (3, 5));
        assert_eq!(unlock(&mut desk), Err(NOT_RAISED));
        assert!(
            !world.told("users warning release index lags the release seen: check the TPM's bus")
        );
        world.disk.unwritable.set(false);
        world.disk.worn.set(false);
        assert_eq!(opens(&world, PASSWORD), Ok(()), "{worn}");
        assert_eq!(values(&world), (3, 6));
    }
}

/// The secret of a server is shown only when the disk has the header it opens,
/// and no index is deleted that a header the disk may have needs.
#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_disk_sealed_again_that_is_only_read_opens_next_with_the_header_it_has() {
    for worn in [false, true] {
        let world = World::default();
        let [recovery, before, _] = setup(&mut world.boot(), "", "").unwrap();
        world.chip.borrow_mut().index.as_mut().unwrap().1 = (4, 5);
        world.disk.unwritable.set(true);
        world.disk.worn.set(worn);
        let mut desk = world.boot();
        assert_eq!(start(&mut desk, &before), Err("reseal"));
        assert_eq!(reseal(&mut desk, &recovery, ""), Err(ONLY_READ));
        assert_eq!(state(&mut desk), State::OnlyRead);
        if worn {
            assert_eq!(start(&mut desk, &recovery), Ok(()));
        } else {
            let secret = reseal(&mut desk, &recovery, "").unwrap();
            world.disk.unwritable.set(false);
            assert_eq!(start(&mut world.boot(), &secret), Ok(()));
        }
        assert_eq!(state(&mut desk), State::Open);
        let Disk::Open(header) = &desk.disk else {
            panic!("the disk is not open");
        };
        assert!(header.says_the_same(&world.disk.header()), "{worn}");
        let indexes = revocations(&world).len();
        assert_eq!(indexes, if worn { 2 } else { 1 });
    }
}

/// The volume takes no writes and the header does, as when a newer release
/// changed the volume: the password before is as dead as after any reseal.
#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_password_replaced_on_a_volume_only_read_no_longer_opens_an_older_header() {
    let (world, recovery) = ready();
    world.disk.unwritable.set(true);
    let before = world.disk.copies.borrow().clone();
    let mut desk = world.boot();
    let sealed = reseal(&mut desk, &recovery, OTHER_PASSWORD).map(drop);
    assert_eq!(sealed, Err(ONLY_READ));
    assert_eq!(revocations(&world).len(), 2);
    assert_eq!(start(&mut desk, &recovery), Ok(()));
    assert_eq!(revocations(&world).len(), 1);
    assert_eq!(unlock(&mut desk), Err("tpm changed"));
    assert_eq!(start(&mut world.boot(), OTHER_PASSWORD), Err(ONLY_READ));
    *world.disk.copies.borrow_mut() = before;
    assert_eq!(start(&mut world.boot(), PASSWORD), Err("reseal"));
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_tpm_that_is_not_capped_opens_no_account_of_a_volume_only_read() {
    let (world, recovery) = ready();
    world.disk.unwritable.set(true);
    world.fail("cap", "extend");
    let mut desk = world.boot();
    assert_eq!(start(&mut desk, PASSWORD), Err(ONLY_READ));
    assert_eq!(start(&mut desk, &recovery), Ok(()));
    assert_eq!(unlock(&mut desk), Err("extend"));
    let code = desk.new_disk_code(&recovery).map(drop);
    assert_eq!(code, Err(ONLY_READ));
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn files_that_ends_before_it_only_reads_leaves_the_disk_closed() {
    let (world, recovery) = ready();
    world.disk.unwritable.set(true);
    let mut desk = world.boot();
    assert_eq!(start(&mut desk, PASSWORD), Err(ONLY_READ));
    world.disk.gone.set(true);
    assert_eq!(start(&mut desk, &recovery), Err(NO_STORAGE));
    assert_eq!(state(&mut desk), State::Failed);
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn an_account_of_a_volume_only_read_shows_what_it_has_and_changes_nothing() {
    let (world, recovery) = ready();
    let mut desk = world.boot();
    start(&mut desk, PASSWORD).unwrap();
    unlock(&mut desk).unwrap();
    let set = |text| {
        let set = SetRequest::default().with_item(Text("note"));
        Request::Set(set.with_text(Text(text)))
    };
    desk.handle_session("ana", &set("kept")).unwrap();

    world.disk.unwritable.set(true);
    world.disk.writes_left.set(Some(0));
    let mut desk = world.boot();
    assert_eq!(start(&mut desk, PASSWORD), Err(ONLY_READ));
    assert_eq!(start(&mut desk, &recovery), Ok(()));
    let get = Request::Get(GetRequest::default().with_item(Text("note")));
    assert!(desk.handle_session("ana", &get).is_err(), "still locked");
    unlock(&mut desk).unwrap();
    let Ok(Answer::Data(text)) = desk.handle_session("ana", &get) else {
        panic!("the item is not read");
    };
    assert_eq!(text.expose()[..], *b"kept");
    let changed = desk.handle_session("ana", &set("lost")).map(drop);
    assert_eq!(changed, Err(ONLY_READ));
}

/// The count goes on from the one the volume has, and starts again from it on
/// every boot.
#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn wrong_passwords_wait_on_a_volume_only_read_too() {
    let (world, recovery) = ready();
    let guess = |desk: &mut Service<'_>, password| {
        let unlock = UnlockRequest::default().with_name(Text("ana"));
        let unlock = Request::Unlock(unlock.with_password(Text(password)));
        desk.handle(&unlock).map(drop)
    };
    let mut desk = world.boot();
    start(&mut desk, PASSWORD).unwrap();
    assert_eq!(guess(&mut desk, WRONG_PASSWORD), Err(WRONG));
    world.disk.unwritable.set(true);
    world.disk.writes_left.set(Some(0));
    for _ in 0..2 {
        let mut desk = world.boot();
        assert_eq!(start(&mut desk, PASSWORD), Err(ONLY_READ));
        assert_eq!(start(&mut desk, &recovery), Ok(()));
        for _ in 0..2 {
            assert_eq!(guess(&mut desk, WRONG_PASSWORD), Err(WRONG));
        }
        assert_eq!(guess(&mut desk, PASSWORD), Err(records::WAIT));
    }
    world.disk.unwritable.set(false);
    world.disk.writes_left.set(None);
    let mut desk = world.boot();
    start(&mut desk, PASSWORD).unwrap();
    assert_eq!(unlock(&mut desk), Ok(()));
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn an_older_release_opens_no_account_of_a_volume_only_read() {
    let (world, recovery) = ready();
    assert_eq!(opens(&world, PASSWORD), Ok(()));
    world.kernel.enforced.set(Some((3, 4)));
    world.disk.unwritable.set(true);
    let mut desk = world.boot();
    assert_eq!(start(&mut desk, PASSWORD), Err(ONLY_READ));
    assert_eq!(start(&mut desk, &recovery), Ok(()));
    assert_eq!(unlock(&mut desk), Err(NEWER_SEEN));
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_volume_only_read_stages_no_secure_boot_key() {
    const STAGED: &str = "users secure boot staged generation=0";
    let (world, recovery) = ready();
    world.kernel.secure_boot.set(Some(0));
    world.disk.unwritable.set(true);
    let mut desk = world.boot();
    assert_eq!(start(&mut desk, PASSWORD), Err(ONLY_READ));
    assert_eq!(start(&mut desk, &recovery), Ok(()));
    assert!(!world.told(STAGED));
    world.disk.unwritable.set(false);
    assert_eq!(opens(&world, PASSWORD), Ok(()));
    assert!(world.told(STAGED));
}

/// The rest of the disk takes writes: the files can be read, and the next boot
/// goes on with the header the disk has.
#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_disk_that_does_not_store_its_new_seal_is_only_read() {
    let (world, recovery) = ready();
    world.replace_tpm();
    world.disk.worn.set(true);
    let mut desk = world.boot();
    assert_eq!(
        reseal(&mut desk, &recovery, OTHER_PASSWORD).map(drop),
        Err(ONLY_READ)
    );
    assert_eq!(state(&mut desk), State::OnlyRead);
    assert!(!world.disk.serving.get());
    let counter = world.chip.borrow().counter;
    assert_eq!(start(&mut desk, &recovery), Ok(()));
    assert!(world.disk.serving.get());
    assert_eq!(unlock(&mut desk), Err("tpm changed"));
    assert_eq!(create(&mut desk, "eva", PASSWORD), Err(ONLY_READ));
    assert_eq!(world.chip.borrow().counter, counter);
    world.disk.worn.set(false);
    assert!(resealed(&world, &recovery).is_ok());
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn the_counter_does_not_move_for_a_disk_without_its_new_seal() {
    let (world, recovery) = ready();
    let counter = world.chip.borrow().counter;
    world.disk.worn.set(true);
    world.disk.moves_on.set(true);
    let mut desk = world.boot();
    let refused = reseal(&mut desk, &recovery, PASSWORD).map(drop);
    assert_eq!(refused, Err("disk header not stored"));
    assert_eq!(state(&mut desk), State::Failed);
    assert_eq!(world.chip.borrow().counter, counter);
    assert!(!world.disk.serving.get());
}

/// No counter tells an older copy apart there, so the code would prove nothing.
#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn without_a_tpm_a_volume_that_takes_no_writes_is_only_read_unasked() {
    let world = World::default();
    let [recovery, ..] = setup(&mut world.boot_without_tpm(), "ana", PASSWORD).unwrap();
    world.disk.unwritable.set(true);
    world.disk.writes_left.set(Some(0));
    for typed in [PASSWORD, &recovery] {
        let mut desk = world.boot_without_tpm();
        assert_eq!(start(&mut desk, typed), Ok(()));
        assert_eq!(state(&mut desk), State::Open);
        assert_eq!(create(&mut desk, "eva", PASSWORD), Err(ONLY_READ));
        assert_eq!(unlock(&mut desk), Ok(()));
        assert_eq!(desk.next_anchor_check(), crate::FOREVER);
    }
}

/// The recovery code typed in place of the password, which moves no counter,
/// is not asked for again.
#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_volume_only_read_opened_with_its_code_asks_for_it_once() {
    let (world, recovery) = ready();
    world.disk.unwritable.set(true);
    world.chip.borrow_mut().boot[0] = 9;
    let tpm = kept_by_the_tpm(&world);
    let mut desk = world.boot();
    assert_eq!(start(&mut desk, &recovery), Ok(()));
    assert_eq!(state(&mut desk), State::Open);
    assert_eq!(desk.desk.check_writable(), Err(ONLY_READ));
    assert_eq!(unlock(&mut desk), Err("opened by recovery code"));
    assert_eq!(kept_by_the_tpm(&world), tpm);
}

/// Its header was not checked against the boot counter, so the index it does
/// not name may be the one of the current disk.
#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn an_older_copy_only_read_with_its_code_deletes_no_index() {
    let (world, recovery) = ready();
    let older = world.disk.copies.borrow().clone();
    let lowest = world.disk.lowest.get();
    let mut desk = world.boot();
    start(&mut desk, PASSWORD).unwrap();
    desk.renew_disk(PASSWORD, OTHER_PASSWORD).unwrap();
    let current = world.disk.copies.replace(older);
    let lowest = world.disk.lowest.replace(lowest);
    let (boot, indexes) = (world.chip.borrow().boot[0], revocations(&world));
    world.disk.unwritable.set(true);
    world.chip.borrow_mut().boot[0] = 9;
    assert_eq!(start(&mut world.boot(), &recovery), Ok(()));
    assert_eq!(revocations(&world), indexes);

    *world.disk.copies.borrow_mut() = current;
    world.disk.lowest.set(lowest);
    world.disk.unwritable.set(false);
    world.chip.borrow_mut().boot[0] = boot;
    assert_eq!(start(&mut world.boot(), OTHER_PASSWORD), Ok(()));
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn without_a_tpm_a_header_the_disk_refuses_is_not_counted_on() {
    let world = World::default();
    setup(&mut world.boot_without_tpm(), "ana", PASSWORD).unwrap();
    world.disk.copies.borrow_mut().as_mut().unwrap()[0].clear();
    world.disk.worn.set(true);
    let mut desk = world.boot_without_tpm();
    assert_eq!(start(&mut desk, PASSWORD), Ok(()));
    assert_eq!(desk.desk.check_writable(), Ok(()));
    let Disk::Open(header) = &desk.disk else {
        panic!("the disk is not open");
    };
    assert_eq!(header.generation(), world.disk.header().generation());
    assert_eq!(unlock(&mut desk), Ok(()));
}
