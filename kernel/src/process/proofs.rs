use super::handles::Table;
use super::*;

/// The system as host tests build it, on standard mutexes.
type System = super::System<crate::lock::host::Host>;

fn any_rights() -> Rights {
    Rights(kani::any::<u64>() & Rights::ALL.with(Rights::PROTOCOL).0)
}

#[kani::proof]
fn contains_is_the_subset_relation() {
    let (held, needed) = (Rights(kani::any()), Rights(kani::any()));
    assert_eq!(held.contains(needed), needed.0 & !held.0 == 0);
    assert!(held.with(needed).contains(held) && held.with(needed).contains(needed));
    assert!(held.contains(Rights::NONE));
}

#[kani::proof]
#[kani::unwind(3)]
fn check_grants_only_held_rights() {
    let given = Rights(kani::any());
    let rights = given.held();
    let mut table = Table::new(1);
    assert_eq!(table.insert((Object::Console, given, FOREVER)), Some(0));
    let (handle, needed): (u64, Rights) = (kani::any(), Rights(kani::any()));
    match table.check(handle, needed) {
        Ok((_, granted)) => assert!(handle == 0 && granted == rights && rights.contains(needed)),
        Err(Error::AccessDenied) => assert!(handle == 0 && !rights.contains(needed)),
        Err(error) => assert!(handle != 0 && error == Error::BadHandle),
    }
}

#[kani::proof]
#[kani::unwind(3)]
fn a_handle_that_debugs_is_never_copied_or_moved() {
    let given = Rights(kani::any()).with(Rights::DEBUG);
    let mut table = Table::new(2);
    assert_eq!(table.insert((Object::Console, given, FOREVER)), Some(0));
    let moved = table.check(0, Rights::TRANSFER);
    assert_eq!(moved.map(|_| ()), Err(Error::AccessDenied));
    let copy = table.duplicate(0, Rights(kani::any()), kani::any());
    assert_eq!(copy, Err(Error::AccessDenied));
}

fn small_table(held: Rights) -> (Table<u8>, [u8; 2]) {
    let objects = [kani::any(), kani::any()];
    let mut table = Table::new(2);
    assert_eq!(table.insert((objects[0], held, kani::any())), Some(0));
    assert_eq!(
        table.insert((objects[1], Rights(kani::any()), kani::any())),
        Some(1)
    );
    (table, objects)
}

#[kani::proof]
#[kani::unwind(4)]
fn duplicate_never_widens_rights_or_passes_the_limit() {
    let held = any_rights();
    let (mut table, objects) = small_table(held);
    assert!(table.close(1).is_ok());
    let (index, rights, expires): (u64, Rights, u64) =
        (kani::any(), Rights(kani::any()), kani::any());
    let until = table.entry(0).map(|handle| handle.2);
    match table.duplicate(index, rights, expires) {
        Ok(slot) => {
            assert!(index == 0 && slot == 1 << 15 | 1);
            assert!(held.contains(Rights::DUPLICATE) && held.contains(rights));
            let limit = until.map(|until| until.min(expires));
            assert_eq!(
                table.entry(slot),
                limit.map(|until| (objects[0], rights, until))
            );
            assert_eq!(table.duplicate(0, rights, expires), Err(Error::NoMemory));
        }
        Err(Error::AccessDenied) => {
            assert!(index == 0 && !(held.contains(Rights::DUPLICATE) && held.contains(rights)));
        }
        Err(error) => assert!(index != 0 && error == Error::BadHandle),
    }
    assert!(table.held() <= table.limit());
}

#[kani::proof]
#[kani::unwind(4)]
fn close_frees_only_the_named_slot_and_its_handle_stays_closed() {
    let (mut table, objects) = small_table(any_rights());
    let index: u64 = kani::any();
    match table.close(index) {
        Ok(object) => {
            assert!(index < 2);
            let kept = 1 - index;
            assert_eq!(object, objects[index as usize]);
            assert_eq!(table.get(index), None);
            assert_eq!(
                table.get(kept).map(|handle| handle.0),
                Some(objects[kept as usize])
            );
            assert_eq!(table.close(index), Err(Error::BadHandle));
            let reused = table.insert((0, Rights::NONE, FOREVER));
            assert_eq!(reused, Some(1 << 15 | index));
            assert_eq!(table.get(index), None);
        }
        Err(error) => assert!(index >= 2 && error == Error::BadHandle && table.held() == 2),
    }
}

#[kani::proof]
#[kani::unwind(4)]
fn lending_keeps_held_handles_within_the_limit() {
    let (mut table, _) = small_table(Rights::NONE);
    table.repay(kani::any_where(|count: &usize| *count <= 2));
    let (limit, count) = (table.limit(), kani::any_where(|count: &usize| *count <= 4));
    assert_eq!(table.lend(count), count <= limit - 2);
    assert!(table.held() <= table.limit());
    if table.insert((0, Rights::NONE, FOREVER)).is_some() {
        assert!(table.held() <= table.limit());
    } else {
        assert_eq!(table.held(), table.limit());
    }
}

/// A deadline for the expiry proof. The table only compares deadlines with
/// each other and with the time, so small values and the two largest cover
/// every order between them, `FOREVER` included.
fn deadline() -> u64 {
    kani::any_where(|until: &u64| *until <= 2 || *until >= FOREVER - 1)
}

#[kani::proof]
#[kani::unwind(3)]
fn expire_removes_exactly_the_handles_past_their_deadline() {
    let deadlines: [u64; 2] = [deadline(), deadline()];
    let mut table = Table::new(2);
    for (object, until) in [1_u8, 2].into_iter().zip(deadlines) {
        table.insert((object, Rights::NONE, until));
    }
    let now = kani::any_where(|now: &u64| *now <= 3 || *now >= FOREVER - 1);
    let gone = deadlines.map(|until| until <= now && until != FOREVER);
    let expired = table.expire(now);
    assert_eq!(table.held() + expired.len(), 2);
    for (slot, until) in deadlines.into_iter().enumerate() {
        let object = slot as u8 + 1;
        let kept = table.entry(slot as u64);
        assert_eq!(kept.is_none(), gone[slot]);
        assert_eq!(expired.contains(&object), gone[slot]);
        if kept.is_some() {
            assert!(table.next_expiry() <= until);
        }
    }
    assert!(table.next_expiry() > now || table.next_expiry() == FOREVER);
}

#[kani::proof]
fn pressure_never_falls_as_memory_tightens() {
    let (used, more, budget) = (kani::any::<u64>(), kani::any::<u64>(), kani::any::<u64>());
    let level = pressure_level(used, budget);
    assert!(level <= pressure::CRITICAL);
    assert!(pressure_level(used.saturating_add(more), budget) >= level);
}

#[kani::proof]
#[kani::unwind(5)]
fn memory_is_freed_once_after_its_last_reference() {
    let count = kani::any_where(|count: &usize| (1..=3).contains(count));
    let frame: u64 = kani::any();
    let mut system = System::new();
    system.memories.push(Some(Memory {
        frames: Vec::from([frame]),
        references: 0,
        owner: (0, 0),
        sealed: false,
    }));
    for _ in 0..count {
        system.retain(Object::Memory { id: 0 });
    }
    for left in (0..count).rev() {
        system.release(Object::Memory { id: 0 });
        let references = system.memories[0].as_ref().map(|memory| memory.references);
        assert_eq!(references, (left > 0).then_some(left));
        assert_eq!(system.freed.len(), usize::from(left == 0));
    }
    system.release(Object::Memory { id: 0 });
    assert!(system.freed.len() == 1 && system.freed[0] == frame);
}

#[kani::proof]
#[kani::unwind(3)]
fn narrow_never_widens_rights_or_changes_the_object() {
    let held = any_rights();
    let (mut table, objects) = small_table(held);
    let (rights, expires): (Rights, u64) = (Rights(kani::any()), kani::any());
    let until = table.entry(0).map(|handle| handle.2);
    let narrowed = table.narrow(0, rights, expires);
    assert_eq!(narrowed.is_ok(), held.contains(rights));
    let (rights, until) = if narrowed.is_ok() {
        (rights, until.map(|until| until.min(expires)))
    } else {
        (held, until)
    };
    assert_eq!(
        table.entry(0),
        until.map(|until| (objects[0], rights, until))
    );
    assert_eq!(table.held(), 2);
}
