//! A files service that crashes and starts again at each step of its volume, on
//! a machine in memory.

use super::*;

/// What a secret gets that reaches a files service that crashes.
const AGAIN: Failure = "files started again";

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_crash_while_the_volume_opens_has_the_secret_typed_again() {
    for at in [volume::OPEN, volume::ADVANCE] {
        let (world, _) = ready();
        world.kernel.enforced.set(Some((3, 6)));
        let mut desk = world.boot();
        world.disk.crashes_at.set(Some(at));
        assert_eq!(start(&mut desk, PASSWORD), Err(AGAIN), "{at}");
        assert!(world.told("users waits for the disk's secret again: files started again"));
        assert_eq!(state(&mut desk), State::Locked);
        assert_eq!(start(&mut desk, WRONG_PASSWORD), Err(WRONG));
        assert_eq!(start(&mut desk, PASSWORD), Ok(()));
        assert_eq!(unlock(&mut desk), Ok(()));
        assert_eq!(values(&world), (3, 6), "the raise is done");
        assert_eq!(
            world.disk.epoch.get(),
            world.chip.borrow().counter.unwrap(),
            "the counter moved once for all"
        );
        assert!(world.disk.holds_no_memory());
        assert_eq!(opens(&world, PASSWORD), Ok(()));
    }
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_crash_while_the_disk_is_sealed_again_has_the_code_typed_again() {
    for at in [volume::OPEN, volume::RESEAL, volume::ADVANCE] {
        let (world, recovery) = ready();
        world.replace_tpm();
        let mut desk = world.boot();
        world.disk.crashes_at.set(Some(at));
        let crashed = reseal(&mut desk, &recovery, OTHER_PASSWORD);
        assert_eq!(crashed, Err(AGAIN), "{at}");
        assert_eq!(state(&mut desk), State::Locked);
        if at == volume::ADVANCE {
            assert_eq!(start(&mut desk, OTHER_PASSWORD), Ok(()), "it was stored");
        } else {
            assert!(reseal(&mut desk, &recovery, OTHER_PASSWORD).is_ok());
        }
        assert_eq!(state(&mut desk), State::Open);
        assert!(world.disk.holds_no_memory());
        assert_eq!(opens(&world, OTHER_PASSWORD).err(), unlock(&mut desk).err());
    }
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_crash_as_the_volume_adopts_the_counter_has_the_code_typed_again() {
    let (world, recovery) = ready();
    world.disk.epoch.set(0);
    let mut desk = world.boot();
    assert_eq!(start(&mut desk, PASSWORD), Err("out of step"));
    world.disk.crashes_at.set(Some(volume::ADOPT));
    assert_eq!(start(&mut desk, &recovery), Err(AGAIN));
    assert_eq!(start(&mut desk, PASSWORD), Err("out of step"));
    assert_eq!(start(&mut desk, &recovery), Ok(()));
    assert_eq!(unlock(&mut desk), Ok(()));
}
