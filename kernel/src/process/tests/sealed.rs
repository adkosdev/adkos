//! Shared memory sealed for good: nobody writes it again, and who receives it
//! can demand that.

use super::*;
use adkos_abi::map;

const PAGES: u64 = 2;

/// `A` with memory of its own.
fn owner() -> (System, User, u64) {
    let (mut system, mut user) = connected();
    let memory = call(
        &mut system,
        &mut user,
        A,
        call::SHARE,
        [PAGES * PAGE, 0, 0, 0],
    );
    user.memory.insert(0x2000, vec![5; 8]);
    (system, user, memory)
}

/// Whether nobody has sealed memory mapped to write.
pub fn no_seal_is_broken(system: &System) -> bool {
    let sealed = |id: usize| system.memories[id].as_ref().is_some_and(|m| m.sealed);
    let mut mappings = system
        .processes
        .values()
        .flat_map(|process| process.mapped.iter().chain(&process.revoked));
    mappings.all(|mapping| !mapping.writable || !sealed(mapping.memory))
}

fn seal(system: &mut System, user: &mut User, id: u32, handle: u64) -> u64 {
    call(system, user, id, call::SEAL, [handle, 0, 0, 0])
}

fn map(system: &mut System, user: &mut User, id: u32, (handle, kind): (u64, u64)) -> u64 {
    call(system, user, id, call::MAP, [handle, 0, 0x3000, kind])
}

/// A handle of `B` to the memory behind `handle` of `A`.
fn lend(system: &mut System, handle: u64, rights: Rights) -> u64 {
    let (object, _) = system.processes[A]
        .handles
        .with(|table| table.get(handle))
        .unwrap();
    system.grant(B, object, rights).unwrap()
}

#[test]
fn sealed_memory_is_never_written_again() {
    let (mut system, mut user, memory) = owner();
    let lent = lend(&mut system, memory, Rights::ALL);
    let fill = |system: &mut System, user: &mut User, id, handle| {
        call(system, user, id, call::FILL, [handle, 0x2000, 8, 0])
    };
    assert_eq!(fill(&mut system, &mut user, B, lent), 8);
    let other = call(&mut system, &mut user, A, call::SHARE, [PAGE, 0, 0, 0]);
    let open = map(&mut system, &mut user, A, (other, map::LENT));
    assert!(open < User::USER_END, "other memory in use changes nothing");
    user.shared.clear();
    assert_eq!(seal(&mut system, &mut user, A, memory), 0);
    assert_eq!(seal(&mut system, &mut user, A, memory), 0);
    let denied = Error::AccessDenied.code();
    for (id, handle) in [(A, memory), (B, lent)] {
        assert_eq!(fill(&mut system, &mut user, id, handle), denied);
        assert_eq!(map(&mut system, &mut user, id, (handle, map::LENT)), denied);
        for kind in [map::ANY, map::MEMORY, map::SEALED] {
            assert!(map(&mut system, &mut user, id, (handle, kind)) < User::USER_END);
        }
    }
    assert_eq!(user.shared, [(2, false); 6]);
    assert_eq!(user.frames.len(), 1, "only the write before the seal");
}

/// Any mapping someone can still write through keeps the memory open, also
/// one whose handle expired and that its process has not closed yet.
#[test]
fn memory_someone_still_writes_is_not_sealed() {
    let (mut system, mut user, memory) = owner();
    let busy = Error::WouldBlock.code();
    let lent = lend(&mut system, memory, Rights::ALL);
    let kinds = (lent, map::LENT);
    let address = map(&mut system, &mut user, B, kinds);
    assert_eq!(seal(&mut system, &mut user, A, memory), busy);
    let sealed = (memory, map::SEALED);
    let denied = Error::AccessDenied.code();
    assert_eq!(map(&mut system, &mut user, A, sealed), denied);
    call(&mut system, &mut user, B, call::UNMAP, [address, 0, 0, 0]);

    let reader = lend(&mut system, memory, Rights::MAP);
    map(&mut system, &mut user, B, (reader, map::MEMORY));
    let brief = [lent, Rights::ALL.0, 1000, 0];
    let brief = call(&mut system, &mut user, B, call::DUPLICATE, brief);
    map(&mut system, &mut user, B, (brief, map::MEMORY));
    user.now = 1000;
    assert_eq!(seal(&mut system, &mut user, A, memory), busy);
    assert!(system.revoking(), "expired, and not closed yet");
    call(&mut system, &mut user, B, call::VERSION, [0; 4]);
    assert!(!system.revoking());
    assert_eq!(seal(&mut system, &mut user, A, memory), 0);
}

#[test]
fn only_who_made_the_memory_seals_it_with_the_write_right() {
    let (mut system, mut user, memory) = owner();
    let lent = lend(&mut system, memory, Rights::ALL);
    let reading = Rights::ALL.0 & !rights::WRITE;
    let reader = [memory, reading, FOREVER, 0];
    let reader = call(&mut system, &mut user, A, call::DUPLICATE, reader);
    for (id, handle, refused) in [
        (B, lent, Error::AccessDenied),
        (A, reader, Error::AccessDenied),
        (A, 1, Error::WrongObject),
        (A, reader + 1, Error::BadHandle),
    ] {
        assert_eq!(seal(&mut system, &mut user, id, handle), refused.code());
    }
    let open = map(&mut system, &mut user, B, (lent, map::LENT));
    assert!(open < User::USER_END, "it stays open");
}

/// Memory that could vanish or be written is never taken for sealed.
#[test]
fn a_receiver_that_demands_a_seal_gets_no_less() {
    let (mut system, mut user, memory) = owner();
    let denied = Error::AccessDenied.code();
    assert_eq!(
        map(&mut system, &mut user, A, (memory, map::SEALED)),
        denied
    );
    assert_eq!(seal(&mut system, &mut user, A, memory), 0);
    let brief = [memory, rights::MAP, 1_000_000, 0];
    let brief = call(&mut system, &mut user, A, call::DUPLICATE, brief);
    assert_eq!(map(&mut system, &mut user, A, (brief, map::SEALED)), denied);
    let kept = lend(&mut system, memory, Rights::MAP);
    let address = map(&mut system, &mut user, B, (kept, map::SEALED));
    assert!(address < User::USER_END);
    system.remove(A);
    assert!(system.freed().is_empty(), "it outlives who made it");
    let other = call(&mut system, &mut user, B, call::SHARE, [PAGE, 0, 0, 0]);
    let open = map(&mut system, &mut user, B, (other, map::LENT));
    assert!(open < User::USER_END, "a seal is of one memory alone");
}

/// Whether the memory behind `handle` of `id` is sealed, by its behaviour.
fn is_sealed(system: &mut System, user: &mut User, id: u32, handle: u64) -> bool {
    let filled = call(system, user, id, call::FILL, [handle, 0x2000, 8, 0]);
    let mapped = map(system, user, id, (handle, map::SEALED));
    filled == Error::AccessDenied.code() && mapped < User::USER_END
}

#[test]
fn a_seal_holds_after_its_maker_restarts() {
    let (mut system, mut user, memory) = owner();
    system.supervise(A, None, 1);
    let lent = lend(&mut system, memory, Rights::ALL);
    assert_eq!(seal(&mut system, &mut user, A, memory), 0);
    assert!(system.restart(A, true).is_some());
    for (id, handle) in [(A, memory), (B, lent)] {
        assert!(is_sealed(&mut system, &mut user, id, handle));
    }
}

/// The parent of an ended maker answers for its memory: a seal stays, and
/// memory left open is the parent's to seal, not before.
#[test]
fn memory_of_an_ended_child_is_its_parents_to_seal() {
    let (mut system, mut user, launcher) = launcher();
    system.processes.get_mut(A).unwrap().budget = 100;
    let child = FIRST_LAUNCHED;
    launch(&mut system, &mut user, launcher, (0x2000, 5), 60);
    let shared = [(); 2].map(|()| {
        let memory = call(&mut system, &mut user, child, call::SHARE, [PAGE, 0, 0, 0]);
        let handles = &system.processes[child].handles;
        let (object, _) = handles.with(|table| table.get(memory)).unwrap();
        (memory, system.grant(A, object, Rights::ALL).unwrap())
    });
    let [(own, sealed), (_, open)] = shared;
    assert_eq!(seal(&mut system, &mut user, child, own), 0);
    let denied = Error::AccessDenied.code();
    assert_eq!(seal(&mut system, &mut user, A, open), denied);
    system.finish(child, crate::UserRun::default());
    user.memory.insert(0x2000, vec![5; 8]);
    assert!(is_sealed(&mut system, &mut user, A, sealed));
    assert!(!is_sealed(&mut system, &mut user, A, open));
    assert_eq!(seal(&mut system, &mut user, A, open), 0);
}

#[test]
fn a_new_process_with_the_number_of_the_maker_does_not_seal() {
    let (mut system, mut user, memory) = owner();
    let lent = lend(&mut system, memory, Rights::ALL);
    let (object, _) = system.processes[B]
        .handles
        .with(|table| table.get(lent))
        .unwrap();
    system.remove(A);
    assert!(system.create(A, QUOTA));
    let handle = system.grant(A, object, Rights::ALL).unwrap();
    let sealed = seal(&mut system, &mut user, A, handle);
    assert_eq!(sealed, Error::AccessDenied.code());
}
