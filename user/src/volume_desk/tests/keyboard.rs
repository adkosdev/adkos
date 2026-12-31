//! The keyboard layout the header of the disk records, for the next boot to
//! start with.

use super::*;
use crate::account::RenewDiskRequest;

/// Asks `desk` to open the disk with `secret`, typed in layout `number`.
fn start_in(desk: &mut Service<'_>, secret: &str, number: u16) -> Result<(), Failure> {
    let request = StartRequest::default()
        .with_secret(Text(secret))
        .with_keyboard(number);
    desk.handle(&Request::Start(request)).map(drop)
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_disk_records_the_layout_that_set_it_up() {
    let world = World::default();
    let mut desk = world.boot();
    assert_eq!(keyboard(&mut desk), 0);
    let request = SetupRequest::default()
        .with_name(Text("ana"))
        .with_password(Text(PASSWORD))
        .with_keyboard(2);
    let Ok(Answer::Setup { recovery, .. }) = desk.handle(&Request::Setup(request)) else {
        panic!("not set up");
    };
    confirm(&mut desk, end_of(recovery.expose())).unwrap();
    assert_eq!(keyboard(&mut desk), 2);
    assert_eq!(world.disk.header().keyboard(), 2);
    assert_eq!(keyboard(&mut world.boot()), 2);
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn an_open_disk_records_another_layout_and_writes_nothing_for_the_same_one() {
    let (world, recovery) = ready();
    let generation = || world.disk.header().generation();
    assert_eq!(opens(&world, PASSWORD), Ok(()));
    let settled = generation();

    assert_eq!(start_in(&mut world.boot(), WRONG_PASSWORD, 2), Err(WRONG));
    assert_eq!((generation(), keyboard(&mut world.boot())), (settled, 0));

    let mut desk = world.boot();
    assert_eq!(start_in(&mut desk, PASSWORD, 2), Ok(()));
    assert_eq!((keyboard(&mut desk), unlock(&mut desk)), (2, Ok(())));
    drop(desk);
    assert!(generation() > settled);
    let settled = generation();
    for told in [2, 0] {
        assert_eq!(start_in(&mut world.boot(), PASSWORD, told), Ok(()));
        assert_eq!((generation(), world.disk.header().keyboard()), (settled, 2));
    }

    let mut desk = world.boot();
    assert_eq!(keyboard(&mut desk), 2);
    assert_eq!(start_in(&mut desk, PASSWORD, 1), Ok(()));
    assert_eq!(keyboard(&mut world.boot()), 1);

    let settled = generation();
    assert_eq!(start_in(&mut world.boot(), &recovery, 2), Ok(()));
    assert_eq!((generation(), keyboard(&mut world.boot())), (settled, 1));
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_new_password_and_a_new_seal_record_the_layout_that_typed_them() {
    let (world, recovery) = ready();
    let mut desk = world.boot();
    start(&mut desk, PASSWORD).unwrap();
    let request = RenewDiskRequest::default()
        .with_proof(Text(PASSWORD))
        .with_password(Text(OTHER_PASSWORD))
        .with_keyboard(2);
    assert!(desk.handle(&Request::RenewDisk(request)).is_ok());
    assert_eq!(keyboard(&mut desk), 2);
    drop(desk);
    assert_eq!(world.disk.header().keyboard(), 2);

    let mut desk = world.boot();
    let request = ResealRequest::default()
        .with_code(Text(&recovery))
        .with_password(Text(PASSWORD))
        .with_keyboard(1);
    assert!(desk.handle(&Request::Reseal(request)).is_ok());
    drop(desk);
    assert_eq!(world.disk.header().keyboard(), 1);
    assert_eq!(start(&mut world.boot(), PASSWORD), Ok(()));
}

/// The layout goes into the header a raise of the release makes, and one that
/// does not fit or is not stored leaves the disk open with the one before.
#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn another_layout_never_costs_what_else_the_header_gets() {
    let (world, _) = ready();
    world.kernel.enforced.set(Some((4, 5)));
    let mut desk = world.boot();
    assert_eq!(start_in(&mut desk, PASSWORD, 2), Ok(()));
    let header = world.disk.header();
    assert_eq!((header.keyboard(), branches(&world)), (2, 2));
    assert_eq!(header.release_seen().unwrap().key_list, 4);
    drop(desk);
    assert_eq!(opens(&world, PASSWORD), Ok(()));

    world.disk.worn.set(true);
    let mut desk = world.boot();
    assert_eq!(start_in(&mut desk, PASSWORD, 1), Ok(()));
    assert_eq!((keyboard(&mut desk), unlock(&mut desk)), (2, Ok(())));
    drop(desk);
    world.disk.worn.set(false);

    let mut full = world.disk.header();
    full.remove_record(RecordKind::Keyboard);
    let key = world.disk.key();
    let free = MAX_HEADER.checked_sub(world.disk.put(&full, &key)).unwrap();
    let mut blob = full.record(RecordKind::WriterKey, 0).unwrap().to_vec();
    blob.extend(vec![0; free]);
    full.set_record(RecordKind::WriterKey, 0, blob);
    assert_eq!(world.disk.put(&full, &key), MAX_HEADER);
    let mut desk = world.boot();
    assert_eq!(start_in(&mut desk, PASSWORD, 1), Ok(()));
    assert_eq!(keyboard(&mut desk), 0);
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn an_older_release_leaves_the_layout_as_it_is() {
    let (world, _) = ready();
    assert_eq!(start_in(&mut world.boot(), PASSWORD, 2), Ok(()));
    world.kernel.enforced.set(Some((3, 4)));
    let stored = world.disk.stored.get();
    assert_eq!(start_in(&mut world.boot(), PASSWORD, 1), Ok(()));
    assert_eq!(world.disk.stored.get(), stored);
    assert_eq!(world.disk.header().keyboard(), 2);
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_volume_out_of_step_tells_no_layout() {
    let (world, _) = ready();
    assert_eq!(start_in(&mut world.boot(), PASSWORD, 2), Ok(()));
    world.disk.epoch.set(world.disk.epoch.get() - 1);
    let mut desk = world.boot();
    assert_eq!(start_in(&mut desk, PASSWORD, 2), Err("out of step"));
    assert_eq!(
        (state(&mut desk), keyboard(&mut desk)),
        (State::OutOfStep, 0)
    );
}
