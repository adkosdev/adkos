use super::{BLOCK, Header, Slot, choose, start};

#[kani::proof]
fn slot_attributes_round_trip() {
    let attributes: u64 = kani::any();
    let slot = Slot::from_attributes(attributes);
    assert_eq!(slot.attributes(attributes), attributes);
    let other = Slot {
        priority: kani::any_where(|value: &u8| *value < 16),
        tries: kani::any_where(|value: &u8| *value < 16),
        successful: kani::any(),
        trying: kani::any(),
    };
    let written = other.attributes(attributes);
    assert_eq!(Slot::from_attributes(written), other);
    assert_eq!(written & !(0x3ff << 48), attributes & !(0x3ff << 48));
}

#[kani::proof]
#[kani::unwind(5)]
fn the_chosen_slot_is_bootable_and_highest() {
    let slots: [Slot; 3] = core::array::from_fn(|_| Slot::from_attributes(kani::any()));
    match choose(&slots) {
        Some(index) => {
            assert!(slots[index].bootable());
            for slot in slots {
                assert!(!slot.bootable() || slot.priority <= slots[index].priority);
            }
        }
        None => assert!(slots.iter().all(|slot| !slot.bootable())),
    }
}

#[kani::proof]
#[kani::unwind(5)]
fn starting_leaves_one_trying_slot_and_spends_one_try() {
    let before: [Slot; 3] = core::array::from_fn(|_| Slot::from_attributes(kani::any()));
    let mut after = before;
    let chosen = start(&mut after);
    assert_eq!(chosen, choose(&before));
    for (index, slot) in after.iter().enumerate() {
        if Some(index) == chosen && !before[index].successful {
            assert!(slot.trying);
            assert_eq!(slot.tries + 1, before[index].tries);
        } else {
            assert!(!slot.trying);
            assert_eq!(slot.tries, before[index].tries);
        }
        assert_eq!(slot.priority, before[index].priority);
        assert_eq!(slot.successful, before[index].successful);
    }
}

/// Whatever a disk claims, a header copy the reader keeps places both copies
/// of the entries, and both headers, outside the usable blocks, so writing a
/// partition never overwrites a table and repairing a table never overwrites
/// a partition.
#[kani::proof]
fn a_kept_table_lies_outside_the_partitions() {
    let header = Header {
        current: kani::any(),
        alternate: kani::any(),
        first_usable: kani::any(),
        last_usable: kani::any(),
        entries: kani::any(),
        count: kani::any(),
        entry_size: kani::any(),
        size: kani::any(),
        entries_crc: kani::any(),
    };
    let (at, last_block): (u64, u64) = (kani::any(), kani::any());
    let primary = at == 1;
    kani::assume(primary || at == last_block);
    let alternate = if primary { last_block } else { 1 };
    kani::assume(header.laid_out_at(at) && header.is_copy_at(at, alternate, last_block));
    let usable = header.first_usable..=header.last_usable;
    let blocks = header.entries_len().div_ceil(BLOCK) as u64;
    let outside = |first: u64| first + blocks <= header.first_usable || first > header.last_usable;
    assert!(!usable.contains(&at) && !usable.contains(&alternate));
    assert!(outside(header.entries));
    let (missing, missing_alternate) = if primary {
        (last_block, 1)
    } else {
        (1, last_block)
    };
    let repaired = header.repaired_entries(missing, missing_alternate).unwrap();
    let end = if primary {
        last_block
    } else {
        header.first_usable
    };
    assert!(outside(repaired) && repaired + blocks <= end);
    kani::cover!(true);
}
