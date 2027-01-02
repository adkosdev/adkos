extern crate std;

use std::vec;
use std::vec::Vec;

use super::{BLOCK, Header, Layout, SLOT, Slot, choose, crc32, entry, seal, start};

const DISK: u64 = 4096;

fn table() -> ([u8; BLOCK], Vec<u8>) {
    let mut entries = vec![0; 128 * 128];
    let slot = Slot {
        priority: 2,
        tries: 0,
        successful: true,
        trying: false,
    };
    entry(
        &mut entries,
        0,
        SLOT,
        [1; 16],
        (64, 1023),
        slot.attributes(0),
    )
    .unwrap();
    entry(&mut entries, 1, SLOT, [2; 16], (1024, 2047), 0).unwrap();
    let layout = Layout {
        current: 1,
        alternate: DISK - 1,
        first_usable: 34,
        last_usable: DISK - 34,
        entries: 2,
        disk: [9; 16],
    };
    let mut block = [0; BLOCK];
    seal(&layout, &mut block, &entries).unwrap();
    (block, entries)
}

#[test]
fn crc32_matches_the_standard_check_value() {
    assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
}

#[test]
fn a_sealed_table_parses_and_lists_its_slots() {
    let (block, entries) = table();
    let header = Header::parse(&block, 1).unwrap();
    assert!(header.entries_valid(&entries));
    let first = header.partition(&entries, 0).unwrap();
    assert_eq!((first.kind, first.first, first.last), (SLOT, 64, 1023));
    assert_eq!(
        Slot::from_attributes(first.attributes),
        Slot {
            priority: 2,
            tries: 0,
            successful: true,
            trying: false
        }
    );
    assert!(header.partition(&entries, 2).is_none());
    assert!(header.partition(&entries, 128).is_none());
    assert!(Header::parse(&block, 2).is_none());
}

#[test]
fn any_flipped_bit_is_refused() {
    let (block, entries) = table();
    let header = Header::parse(&block, 1).unwrap();
    for at in 0..92 {
        let mut broken = block;
        broken[at] ^= 1;
        assert!(Header::parse(&broken, 1).is_none(), "header byte {at}");
    }
    let mut broken = entries.clone();
    broken[40] ^= 1;
    assert!(!header.entries_valid(&broken));
    assert!(!header.entries_valid(&entries[..128]));
}

#[test]
fn setting_attributes_reseals_both_checksums() {
    let (mut block, mut entries) = table();
    let mut header = Header::parse(&block, 1).unwrap();
    let pending = Slot {
        priority: 3,
        tries: 6,
        successful: false,
        trying: true,
    };
    header
        .set_attributes(&mut block, &mut entries, 1, pending.attributes(1 << 60))
        .unwrap();
    let header = Header::parse(&block, 1).unwrap();
    assert!(header.entries_valid(&entries));
    let attributes = header.partition(&entries, 1).unwrap().attributes;
    assert_eq!(Slot::from_attributes(attributes), pending);
    assert_eq!(attributes >> 60, 1);
}

#[test]
fn the_highest_bootable_priority_wins() {
    let slot = |priority, tries, successful| Slot {
        priority,
        tries,
        successful,
        trying: false,
    };
    assert_eq!(choose(&[slot(1, 0, true), slot(2, 3, false)]), Some(1));
    assert_eq!(choose(&[slot(1, 0, true), slot(2, 0, false)]), Some(0));
    assert_eq!(choose(&[slot(2, 0, true), slot(2, 5, false)]), Some(0));
    assert_eq!(choose(&[slot(0, 5, true), slot(0, 0, true)]), None);
    assert_eq!(choose(&[]), None);
}

#[test]
fn a_new_slot_gets_its_tries_and_then_falls_back() {
    let old = Slot {
        priority: 1,
        tries: 0,
        successful: true,
        trying: true,
    };
    let new = Slot {
        priority: 2,
        tries: 2,
        successful: false,
        trying: false,
    };
    let mut slots = [old, new];
    for left in [1, 0] {
        assert_eq!(start(&mut slots), Some(1));
        assert_eq!((slots[1].tries, slots[1].trying), (left, true));
        assert!(!slots[0].trying);
    }
    assert_eq!(start(&mut slots), Some(0));
    assert_eq!(
        slots[0],
        Slot {
            trying: false,
            ..old
        }
    );
    assert!(!slots[1].trying);
    slots[1] = new;
    assert_eq!(start(&mut slots), Some(1));
    slots[1] = slots[1].confirmed();
    assert!(slots[1].successful && !slots[1].trying);
    for _ in 0..3 {
        assert_eq!(start(&mut slots), Some(1));
        assert_eq!(slots[1], Slot { tries: 1, ..new }.confirmed());
    }
}

struct Memory(Vec<[u8; BLOCK]>);

impl super::Disk for Memory {
    fn read(&mut self, block: u64, data: &mut [u8]) -> bool {
        let found = self.0.get(usize::try_from(block).unwrap());
        found
            .inspect(|stored| data.copy_from_slice(&stored[..]))
            .is_some()
    }

    fn write(&mut self, block: u64, data: &[u8]) -> bool {
        let found = self.0.get_mut(usize::try_from(block).unwrap());
        found.map(|stored| stored.copy_from_slice(data)).is_some()
    }

    fn flush(&mut self) -> bool {
        true
    }

    fn last_block(&self) -> u64 {
        u64::try_from(self.0.len()).unwrap().checked_sub(1).unwrap()
    }
}

fn memory() -> Memory {
    let (primary, entries) = table();
    let mut disk = Memory(vec![[0; BLOCK]; usize::try_from(DISK).unwrap()]);
    disk.0[1] = primary;
    let last = DISK - 1;
    let layout = Layout {
        current: last,
        alternate: 1,
        first_usable: 34,
        last_usable: DISK - 34,
        entries: last - 32,
        disk: [9; 16],
    };
    let mut backup = [0; BLOCK];
    seal(&layout, &mut backup, &entries).unwrap();
    disk.0[usize::try_from(last).unwrap()] = backup;
    for (chunk, block) in entries.chunks(BLOCK).zip(&mut disk.0[2..]) {
        block.copy_from_slice(chunk);
    }
    let backup_entries = usize::try_from(last - 32).unwrap();
    for (chunk, block) in entries.chunks(BLOCK).zip(&mut disk.0[backup_entries..]) {
        block.copy_from_slice(chunk);
    }
    disk
}

fn attributes(disk: &mut Memory, index: usize) -> u64 {
    let mut buffer = vec![0; super::TABLE_BUFFER];
    let table = super::Table::load(disk, &mut buffer).unwrap();
    table.partition(index).unwrap().attributes
}

#[test]
fn both_copies_take_a_change_and_either_one_survives_alone() {
    let mut disk = memory();
    let mut buffer = vec![0; super::TABLE_BUFFER];
    let mut table = super::Table::load(&mut disk, &mut buffer).unwrap();
    let slots: Vec<usize> = table.slots().map(|(index, _)| index).collect();
    assert_eq!(slots, [0, 1]);
    assert!(table.set(&mut disk, 1, 0x7 << 48));
    let pristine = disk.0.clone();
    disk.0[1][0] ^= 1;
    assert_eq!(attributes(&mut disk, 1), 0x7 << 48);
    disk.0 = pristine;
    let last = disk.0.len() - 1;
    disk.0[last][0] ^= 1;
    assert_eq!(attributes(&mut disk, 1), 0x7 << 48);
    disk.0[1][0] ^= 1;
    let mut buffer = vec![0; super::TABLE_BUFFER];
    assert!(super::Table::load(&mut disk, &mut buffer).is_none());
}

#[test]
fn a_stale_backup_follows_the_primary() {
    let mut disk = memory();
    let stale = disk.0.clone();
    let mut buffer = vec![0; super::TABLE_BUFFER];
    let mut table = super::Table::load(&mut disk, &mut buffer).unwrap();
    assert!(table.set(&mut disk, 1, 0x5 << 48));
    let last = disk.0.len() - 1;
    disk.0[last - 32..=last].copy_from_slice(&stale[last - 32..=last]);
    let mut buffer = vec![0; super::TABLE_BUFFER];
    let mut table = super::Table::load(&mut disk, &mut buffer).unwrap();
    assert!(table.set(&mut disk, 0, 0x1 << 48));
    disk.0[1][0] ^= 1;
    assert_eq!(attributes(&mut disk, 1), 0x5 << 48);
    assert_eq!(attributes(&mut disk, 0), 0x1 << 48);
}

#[test]
fn entries_outside_the_metadata_area_are_refused() {
    let (_, entries) = table();
    for at in [0, 1, 34, 1000, DISK - 1] {
        let layout = Layout {
            current: 1,
            alternate: DISK - 1,
            first_usable: 34,
            last_usable: DISK - 34,
            entries: at,
            disk: [9; 16],
        };
        let mut block = [0; BLOCK];
        seal(&layout, &mut block, &entries).unwrap();
        assert!(Header::parse(&block, 1).is_none(), "entries at {at}");
    }
}

struct Stuck(Memory);

impl super::Disk for Stuck {
    fn read(&mut self, block: u64, data: &mut [u8]) -> bool {
        self.0.read(block, data)
    }

    fn write(&mut self, block: u64, data: &[u8]) -> bool {
        block != 1 && self.0.write(block, data)
    }

    fn flush(&mut self) -> bool {
        true
    }

    fn last_block(&self) -> u64 {
        self.0.last_block()
    }
}

#[test]
fn an_update_counts_only_when_the_copy_read_first_takes_it() {
    let mut disk = Stuck(memory());
    let mut buffer = vec![0; super::TABLE_BUFFER];
    let mut table = super::Table::load(&mut disk, &mut buffer).unwrap();
    assert!(!table.set(&mut disk, 1, 0x7 << 48));
    disk.0.0[1][0] ^= 1;
    let mut buffer = vec![0; super::TABLE_BUFFER];
    let mut table = super::Table::load(&mut disk, &mut buffer).unwrap();
    assert!(table.set(&mut disk, 1, 0x3 << 48));
    assert_eq!(attributes(&mut disk.0, 1), 0x3 << 48);
}

fn reseal_primary(disk: &mut Memory, alternate: u64, last_usable: u64) {
    let mut entries = vec![0; 128 * 128];
    for (chunk, block) in entries.chunks_mut(BLOCK).zip(&disk.0[2..]) {
        chunk.copy_from_slice(&block[..chunk.len()]);
    }
    let layout = Layout {
        current: 1,
        alternate,
        first_usable: 34,
        last_usable,
        entries: 2,
        disk: [9; 16],
    };
    seal(&layout, &mut disk.0[1], &entries).unwrap();
}

#[test]
fn copies_must_sit_at_both_ends_of_the_disk_and_agree() {
    let last = usize::try_from(DISK - 1).unwrap();
    for (alternate, last_usable) in [
        (1000, DISK - 34),
        (DISK - 1, DISK - 1),
        (DISK - 1, DISK - 40),
    ] {
        let usable = 34..=usize::try_from(last_usable.min(DISK - 34)).unwrap();
        let mut disk = memory();
        reseal_primary(&mut disk, alternate, last_usable);
        let pristine = disk.0.clone();
        let mut buffer = vec![0; super::TABLE_BUFFER];
        let mut table = super::Table::load(&mut disk, &mut buffer).unwrap();
        assert!(table.set(&mut disk, 1, 0x7 << 48));
        for (at, (now, before)) in disk.0.iter().zip(&pristine).enumerate() {
            assert!(
                now == before || (at >= 1 && !usable.contains(&at) && at <= last),
                "block {at} written with alternate {alternate}, last usable {last_usable}"
            );
        }
        assert_eq!(attributes(&mut disk, 1), 0x7 << 48);
    }
}

#[test]
fn each_copy_is_read_alone_whatever_the_other_says() {
    let mut disk = memory();
    reseal_primary(&mut disk, 1000, 900);
    let mut buffer = vec![0; super::TABLE_BUFFER];
    let count = |table: super::Table<'_>| (0..128).filter_map(|at| table.partition(at)).count();
    let load = super::Table::load(&mut disk, &mut buffer).map(count);
    let backup = super::Table::backup(&mut disk, &mut buffer).map(count);
    assert!(backup.is_some_and(|backup| backup > 0));
    assert_eq!(load, backup);
    let primary = super::Table::primary(&mut disk, &mut buffer).unwrap();
    assert_eq!(primary.copies[0].as_ref().unwrap().header.alternate, 1000);
    assert!(primary.copies[1].is_none());
    disk.0[1][0] ^= 1;
    assert!(super::Table::primary(&mut disk, &mut buffer).is_none());
    let last = usize::try_from(DISK - 1).unwrap();
    disk.0[last][0] ^= 1;
    assert!(super::Table::backup(&mut disk, &mut buffer).is_none());
}

#[test]
fn a_backup_with_its_entries_on_the_primary_side_is_ignored() {
    let mut disk = memory();
    let (_, entries) = table();
    let last = DISK - 1;
    let layout = Layout {
        current: last,
        alternate: 1,
        first_usable: 100,
        last_usable: DISK - 34,
        entries: 40,
        disk: [9; 16],
    };
    seal(
        &layout,
        &mut disk.0[usize::try_from(last).unwrap()],
        &entries,
    )
    .unwrap();
    for (index, chunk) in entries.chunks(BLOCK).enumerate() {
        disk.0[40 + index].copy_from_slice(chunk);
    }
    disk.0[1][0] ^= 1;
    let mut buffer = vec![0; super::TABLE_BUFFER];
    assert!(super::Table::load(&mut disk, &mut buffer).is_none());
}

#[test]
fn a_token_names_one_partition_and_is_never_zero() {
    let mut disk = memory();
    let mut buffer = vec![0; super::TABLE_BUFFER];
    let table = super::Table::load(&mut disk, &mut buffer).unwrap();
    let with = |unique| super::Partition {
        unique,
        ..table.partition(0).unwrap()
    };
    let mut unique = [0; 16];
    unique[..6].copy_from_slice(b"\x01adkos");
    let first = with(unique).token();
    unique[0] = 2;
    let second = with(unique).token();
    assert_ne!(first, second);
    assert!(first > 0 && first < 1 << super::TOKEN_BITS);
    assert_eq!(with([7; 16]).token(), 1);
}

/// A disk whose table lists up to two slots with these unique GUIDs and
/// attributes.
fn slot_disk(slots: &[([u8; 16], u64)]) -> Memory {
    let mut disk = memory();
    let mut entries = vec![0; 128 * 128];
    let ranges = [(64, 127), (128, 191)];
    for (index, ((unique, attributes), range)) in slots.iter().zip(ranges).enumerate() {
        entry(&mut entries, index, SLOT, *unique, range, *attributes).unwrap();
    }
    for (chunk, block) in entries.chunks(BLOCK).zip(&mut disk.0[2..]) {
        block.copy_from_slice(chunk);
    }
    reseal_primary(&mut disk, DISK - 1, DISK - 34);
    disk.0[usize::try_from(DISK - 1).unwrap()][0] ^= 1;
    disk
}

#[test]
fn only_the_one_slot_on_trial_with_the_token_is_confirmed() {
    let slot = Slot {
        priority: 2,
        tries: 2,
        successful: false,
        trying: true,
    };
    let required = 1;
    let on_trial = slot.attributes(required);
    let confirmed = slot.confirmed().attributes(required);
    let other = [1; 16];
    // Halves that differ, so the token is not the one `other` gets.
    let mut unique = [5; 16];
    unique[0] = 6;
    let cases = [
        (vec![(other, 0), (unique, on_trial)], Some(1)),
        (vec![(unique, confirmed)], None),
        (vec![(other, on_trial)], None),
        (vec![(unique, confirmed), (unique, on_trial)], None),
    ];
    let token = super::Partition {
        kind: SLOT,
        unique,
        first: 0,
        last: 0,
        attributes: 0,
    }
    .token();
    for (slots, expected) in cases {
        let mut disk = slot_disk(&slots);
        let mut buffer = vec![0; super::TABLE_BUFFER];
        let table = super::Table::load(&mut disk, &mut buffer).unwrap();
        let found = table.confirmation(token);
        assert_eq!(found.map(|(index, _)| index), expected, "{slots:?}");
        if let Some((_, attributes)) = found {
            assert_eq!(attributes, confirmed);
        }
        assert_eq!(table.confirmation(0), None);
    }
}

#[test]
fn finds_partitions_by_kind() {
    let mut disk = memory();
    let mut buffer = vec![0; super::TABLE_BUFFER];
    let table = super::Table::load(&mut disk, &mut buffer).unwrap();
    let slots: Vec<u64> = table.of_kind(SLOT).map(|(_, slot)| slot.first).collect();
    assert_eq!(slots, [64, 1024]);
    assert_eq!(table.of_kind(super::REPORTS).count(), 0);
}

#[test]
fn a_backup_alone_cannot_open_the_front_tables_to_partitions() {
    let (_, entries) = table();
    let last = DISK - 1;
    for (first_usable, last_usable) in [(0, DISK - 34), (33, DISK - 34), (34, DISK - 33)] {
        let layout = Layout {
            current: last,
            alternate: 1,
            first_usable,
            last_usable,
            entries: last - 32,
            disk: [9; 16],
        };
        let mut block = [0; BLOCK];
        seal(&layout, &mut block, &entries).unwrap();
        assert!(
            Header::parse(&block, last).is_none(),
            "usable {first_usable}..={last_usable}"
        );
    }
}

fn data_disk(partitions: &[([u8; 16], (u64, u64))]) -> Memory {
    let mut disk = memory();
    let mut entries = vec![0; 128 * 128];
    for (index, (kind, range)) in partitions.iter().enumerate() {
        entry(&mut entries, index, *kind, [3; 16], *range, 0).unwrap();
    }
    for (chunk, block) in entries.chunks(BLOCK).zip(&mut disk.0[2..]) {
        block.copy_from_slice(chunk);
    }
    reseal_primary(&mut disk, DISK - 1, DISK - 34);
    disk.0[usize::try_from(DISK - 1).unwrap()][0] ^= 1;
    disk
}

#[test]
fn the_data_partition_must_be_unique_and_apart() {
    let data = super::DATA;
    for (partitions, expected) in [
        (&[(SLOT, (64, 1023)), (data, (1024, 2047))][..], Some(1024)),
        (&[(SLOT, (64, 1023)), (data, (1000, 2047))][..], None),
        (&[(data, (64, 1023)), (data, (1024, 2047))][..], None),
        (&[(SLOT, (64, 1023))][..], None),
    ] {
        let mut disk = data_disk(partitions);
        let mut buffer = vec![0; super::TABLE_BUFFER];
        let table = super::Table::load(&mut disk, &mut buffer).unwrap();
        assert_eq!(
            table.sole(data).map(|partition| partition.first),
            expected,
            "{partitions:?}"
        );
    }
}

#[test]
fn device_path_nodes_end_or_move_on() {
    use super::device_path::{Node, node};
    assert_eq!(node([0x7f, 0xff, 4, 0]), Some(Node::End));
    assert_eq!(node([0x7f, 0x01, 4, 0]), Some(Node::Next(4)));
    assert_eq!(node([0x04, 0x01, 0x2a, 0]), Some(Node::Next(42)));
    for short in 0..4 {
        assert_eq!(node([0x01, 0x01, short, 0]), None);
    }
}

/// The header at `at` of a path in `bytes`, if it fits.
fn header_in(bytes: &[u8], at: usize) -> Option<[u8; 4]> {
    bytes.get(at..at.checked_add(4)?)?.try_into().ok()
}

#[test]
fn a_device_path_is_measured_up_to_its_end_node() {
    use super::device_path::len;
    let path = [1, 1, 6, 0, 0, 0, 2, 1, 4, 0, 0x7f, 0xff, 4, 0];
    assert_eq!(len(|at| header_in(&path, at)), Some(10));
    assert_eq!(len(|at| header_in(&path[..12], at)), None);
    assert_eq!(
        len(|at| header_in(&[1, 1, 3, 0, 0x7f, 0xff, 4, 0], at)),
        None
    );
}

#[test]
fn a_device_path_may_reach_but_not_pass_the_bound() {
    use super::device_path::{MAX_LEN, len};
    let path_of = |nodes: usize| {
        let mut path: Vec<u8> = (0..nodes).flat_map(|_| [1, 1, 4, 0]).collect();
        path.extend([0x7f, 0xff, 4, 0]);
        path
    };
    let at_bound = path_of(MAX_LEN / 4);
    assert_eq!(len(|at| header_in(&at_bound, at)), Some(MAX_LEN));
    let past = path_of(MAX_LEN / 4 + 1);
    assert_eq!(len(|at| header_in(&past, at)), None);
    let mut asked = Vec::new();
    let long_node = [1, 1, 0xff, 0xff];
    let jumped = len(|at| {
        asked.push(at);
        Some(if at == 0 {
            long_node
        } else {
            [0x7f, 0xff, 4, 0]
        })
    });
    assert_eq!((jumped, asked), (None, vec![0]));
}

#[test]
fn the_whole_disk_is_the_longest_strict_prefix() {
    use super::device_path::whole_disk;
    let partition: &[u8] = b"pci/nvme1/hd2";
    let disks: [(u8, &[u8]); 5] = [
        (1, b"pci"),
        (2, b"pci/nvme1"),
        (3, b"pci/nvme10"),
        (4, b"pci/nvme1/hd2"),
        (5, b"usb/disk"),
    ];
    assert_eq!(whole_disk(partition, disks), Some(2));
    assert_eq!(whole_disk(partition, [(4, partition)]), None);
    assert_eq!(whole_disk::<u8>(partition, []), None);
}

fn backup(entries: u64, count: u32) -> Header {
    Header {
        current: DISK - 1,
        alternate: 1,
        first_usable: 34,
        last_usable: DISK - 34,
        entries,
        count,
        entry_size: 128,
        size: 92,
        entries_crc: 0,
    }
}

#[test]
fn a_backup_s_entries_may_touch_neither_the_usable_blocks_nor_its_header() {
    let at = DISK - 1;
    assert!(backup(DISK - 33, 128).laid_out_at(at));
    assert!(!backup(DISK - 34, 128).laid_out_at(at));
    assert!(!backup(34, 128).laid_out_at(at));
    assert!(backup(DISK - 2, 0).laid_out_at(at));
    assert!(!backup(at, 0).laid_out_at(at));
}

#[test]
fn the_usable_blocks_end_before_the_missing_backup_s_entries() {
    let last = DISK - 1;
    let primary = |last_usable| Header {
        current: 1,
        alternate: last,
        last_usable,
        ..backup(2, 128)
    };
    assert!(primary(last - 33).laid_out_at(1));
    assert!(!primary(last - 32).laid_out_at(1));
}

#[test]
fn entries_that_start_at_the_usable_blocks_are_not_before_them() {
    assert_eq!(backup(33, 0).room(DISK - 1), Some(1));
    assert_eq!(backup(34, 0).room(DISK - 1), Some(DISK - 35));
}

#[test]
fn copies_of_different_layouts_are_not_the_same_table() {
    let one = backup(2, 128);
    assert!(one.same_layout(&Header {
        current: 1,
        ..backup(DISK - 33, 128)
    }));
    for other in [
        Header {
            first_usable: 35,
            ..backup(2, 128)
        },
        Header {
            last_usable: DISK - 35,
            ..backup(2, 128)
        },
        backup(2, 127),
        Header {
            entry_size: 256,
            ..backup(2, 128)
        },
    ] {
        assert!(!one.same_layout(&other), "{other:?}");
    }
    let mut disk = memory();
    let mut buffer = vec![0; super::TABLE_BUFFER];
    let both = |disk: &mut Memory, buffer: &mut [u8]| {
        super::Table::load(disk, buffer).is_some_and(|table| table.copies[1].is_some())
    };
    assert!(both(&mut disk, &mut buffer));
    reseal_primary(&mut disk, DISK - 1, DISK - 40);
    assert!(!both(&mut disk, &mut buffer));
}

#[test]
fn a_partition_lies_inside_the_usable_blocks_or_is_none() {
    let header = backup(DISK - 33, 128);
    for (kind, blocks, listed) in [
        (SLOT, (34, DISK - 34), true),
        (SLOT, (40, 40), true),
        (SLOT, (33, 50), false),
        (SLOT, (50, 49), false),
        (SLOT, (50, DISK - 33), false),
        ([0; 16], (40, 50), false),
    ] {
        let mut entries = vec![0; 128];
        entry(&mut entries, 0, kind, [1; 16], blocks, 0).unwrap();
        let found = header.partition(&entries, 0);
        assert_eq!(found.is_some(), listed, "{blocks:?}");
    }
}

#[test]
fn a_copy_is_told_apart_by_exact_bounds() {
    let last = DISK - 1;
    let after = backup(DISK - 33, 128);
    let mut before = backup(2, 128);
    before.alternate = last;
    assert!(after.is_copy_at(last, 1));
    assert!(!backup(DISK - 34, 128).is_copy_at(last, 1));
    assert!(before.is_copy_at(1, last));
    let mut touching = before;
    touching.entries = touching.first_usable;
    assert!(!touching.is_copy_at(1, last));
    let mut overrunning = after;
    overrunning.last_usable = last;
    overrunning.entries = last + 1;
    assert!(!overrunning.is_copy_at(last, 1));
    let mut same = after;
    same.alternate = last;
    assert!(same.is_copy_at(last, last));
    assert_eq!(after.repaired_entries(last, last), Some(DISK - 33));
    assert_eq!(after.repaired_entries(1, last), Some(2));
}
