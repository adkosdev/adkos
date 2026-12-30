use super::settling::ONLY_READ;
use super::*;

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
    assert!(world.told("users unavailable reason=only read"));
    assert_eq!(unlock(&mut desk), Err(ONLY_READ));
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
    assert_eq!(unlock(&mut desk), Err(ONLY_READ));
    assert_eq!(kept_by_the_tpm(&world), tpm);
    assert_eq!(start(&mut world.boot(), PASSWORD), Err("out of step"));
}

/// A release that raises the values the loader enforces opens the volume too,
/// and raises nothing, whether or not the disk took the header it needs.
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
        assert_eq!(unlock(&mut desk), Err(ONLY_READ));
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
        assert_eq!(unlock(&mut desk), Err(ONLY_READ));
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
    assert_eq!(start(&mut world.boot(), OTHER_PASSWORD), Err(ONLY_READ));
    *world.disk.copies.borrow_mut() = before;
    assert_eq!(start(&mut world.boot(), PASSWORD), Err("reseal"));
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_tpm_that_is_not_capped_is_told_and_the_disk_is_only_read_all_the_same() {
    let (world, recovery) = ready();
    world.disk.unwritable.set(true);
    world.fail("cap", "extend");
    let mut desk = world.boot();
    assert_eq!(start(&mut desk, PASSWORD), Err(ONLY_READ));
    assert_eq!(start(&mut desk, &recovery), Ok(()));
    assert!(world.told("users warning the tpm may still release the disk secret reason=extend"));
    assert_eq!(unlock(&mut desk), Err(ONLY_READ));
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
