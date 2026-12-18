//! The partition table of a hostile disk or USB stick. The fuzzer's bytes
//! lay out both headers and their entries, which are sealed with valid
//! checksums so the reader gets past them, then flip bytes anywhere on the
//! disk. Reading must not panic; every partition it lists must lie inside
//! the disk; and changing one partition's attributes must leave both copies
//! whole, apart from every partition, write only their blocks and read back
//! with the change. The readers the loader and `files` use on the table
//! must agree with it: the slots are the slot partitions, a slot's state
//! survives a round trip through its attributes, starting a boot picks the
//! highest bootable slot and spends one of its tries, a boot token is never
//! 0 and fits its bits, and the data partition's mode is that of the first
//! data partition.
#![no_main]

use std::collections::BTreeSet;

use adkos_bytes::le;
use adkos_gpt::installed::{self, Mode};
use adkos_gpt::{
    BLOCK, DATA, Disk, Header, Layout, MAX_ENTRIES, Partition, REPORTS, SLOT, STAGING, Slot,
    TABLE_BUFFER, TOKEN_BITS, Table,
};
use libfuzzer_sys::fuzz_target;

const ENTRY: usize = 128;
const MAX_COUNT: usize = 16;
const KINDS: [[u8; 16]; 4] = [SLOT, DATA, REPORTS, STAGING];
/// The most slots the loader keeps, from the first listed on.
const LOADER_SLOTS: usize = 4;
/// The attribute bits that hold a slot's state: priority, tries and the
/// successful and trying marks.
const STATE_BITS: u64 = 0x3ff << 48;

/// A disk in memory that remembers which blocks were written.
struct Memory {
    blocks: Vec<[u8; BLOCK]>,
    written: BTreeSet<u64>,
}

impl Disk for Memory {
    fn read(&mut self, block: u64, data: &mut [u8]) -> bool {
        let Some(stored) = usize::try_from(block)
            .ok()
            .and_then(|at| self.blocks.get(at))
        else {
            return false;
        };
        let len = data.len().min(BLOCK);
        data[..len].copy_from_slice(&stored[..len]);
        true
    }

    fn write(&mut self, block: u64, data: &[u8]) -> bool {
        let Some(stored) = usize::try_from(block)
            .ok()
            .and_then(|at| self.blocks.get_mut(at))
        else {
            return false;
        };
        let len = data.len().min(BLOCK);
        stored[..len].copy_from_slice(&data[..len]);
        self.written.insert(block);
        true
    }

    fn flush(&mut self) -> bool {
        true
    }

    fn last_block(&self) -> u64 {
        self.blocks.len() as u64 - 1
    }
}

/// Takes the next byte, or 0 once the input runs out.
fn next(data: &mut &[u8]) -> u8 {
    let Some((&byte, rest)) = data.split_first() else {
        return 0;
    };
    *data = rest;
    byte
}

/// The entries the fuzzer chooses: a kind (empty, a slot, data, reports,
/// staging or one repeated byte), a range, two attribute bytes (bits 48 to
/// 55, which hold a slot's priority and tries or the data partition's mode,
/// and bits 56 to 63, which hold a slot's successful and trying marks) and a
/// byte that fills half the unique GUID, so that boot tokens vary and may
/// collide.
fn entries(data: &mut &[u8], count: usize) -> Vec<u8> {
    let mut entries = vec![0; count * ENTRY];
    for index in 0..count {
        let kind = match next(data) % 6 {
            0 => continue,
            choice @ 1..=4 => KINDS[usize::from(choice) - 1],
            _ => [next(data); 16],
        };
        let range = (u64::from(next(data)), u64::from(next(data)));
        let attributes = u64::from(next(data)) << 48 | u64::from(next(data)) << 56;
        let mut unique = [index as u8 + 1; 16];
        unique[..8].fill(next(data));
        let _ = adkos_gpt::entry(&mut entries, index, kind, unique, range, attributes);
    }
    entries
}

/// Writes `entries` from block `at`, as far as the disk goes.
fn put_entries(disk: &mut Memory, at: u64, entries: &[u8]) {
    for (chunk, block) in entries.chunks(BLOCK).zip(at..) {
        if let Some(stored) = disk.blocks.get_mut(block as usize) {
            stored.fill(0);
            stored[..chunk.len()].copy_from_slice(chunk);
        }
    }
}

/// A disk of 8 to 135 blocks with a primary and a backup header placed where
/// the fuzzer says, sealed over the entries it chose, then the byte flips
/// that follow.
fn disk(mut data: &[u8]) -> Memory {
    let data = &mut data;
    let len = 8 + usize::from(next(data) % 128);
    let mut disk = Memory {
        blocks: vec![[0; BLOCK]; len],
        written: BTreeSet::new(),
    };
    let last = disk.last_block();
    let count = 1 + usize::from(next(data)) % MAX_COUNT;
    let primary_entries = entries(data, count);
    let (first_usable, last_usable) = (u64::from(next(data)), u64::from(next(data)));
    let copies = [
        (1, last, 2 + u64::from(next(data) % 4)),
        (last, 1, last.saturating_sub(1 + u64::from(next(data) % 4))),
    ];
    let backup_entries = if next(data) & 1 == 0 {
        primary_entries.clone()
    } else {
        entries(data, count)
    };
    for ((current, alternate, at), entries) in
        copies.into_iter().zip([primary_entries, backup_entries])
    {
        let layout = Layout {
            current,
            alternate,
            first_usable,
            last_usable,
            entries: at,
            disk: [9; 16],
        };
        let mut header = [0; BLOCK];
        if adkos_gpt::seal(&layout, &mut header, &entries).is_some() {
            put_entries(&mut disk, at, &entries);
            disk.blocks[current as usize] = header;
        }
    }
    while let [low, high, value, rest @ ..] = data {
        let at = usize::from(le::u16([*low, *high])) % (len * BLOCK);
        disk.blocks[at / BLOCK][at % BLOCK] ^= *value;
        *data = rest;
    }
    disk
}

/// The blocks both copies of the table take on `disk`, each header and its
/// entries, once a change has made both whole.
fn table_blocks(disk: &Memory) -> BTreeSet<u64> {
    let mut blocks = BTreeSet::new();
    for at in [1, disk.last_block()] {
        let header = Header::parse(&disk.blocks[at as usize], at)
            .expect("both copies are whole after a change");
        let len = header.entries_len().div_ceil(BLOCK) as u64;
        blocks.insert(at);
        blocks.extend(header.entries..header.entries + len);
    }
    blocks
}

/// Every partition the table lists, by index, up to the most entries a
/// header can hold, so that a header whose count was flipped is covered.
fn listed(table: &Table<'_>) -> Vec<(usize, Partition)> {
    (0..MAX_ENTRIES / ENTRY)
        .filter_map(|index| table.partition(index).map(|partition| (index, partition)))
        .collect()
}

/// The slots are exactly the slot partitions listed, each one's state
/// survives a round trip through its attributes, and its token is never 0
/// and fits its bits. A boot then runs over the slots the loader keeps.
fn check_slots(table: &Table<'_>, partitions: &[(usize, Partition)]) {
    let slots: Vec<(usize, Partition)> = table.slots().collect();
    let expected: Vec<_> = partitions
        .iter()
        .filter(|(_, partition)| partition.kind == SLOT)
        .copied()
        .collect();
    assert_eq!(slots, expected);
    for (_, partition) in &slots {
        let state = Slot::from_attributes(partition.attributes);
        assert_eq!(state.attributes(partition.attributes), partition.attributes);
        let token = partition.token();
        assert!(token != 0 && token < 1 << TOKEN_BITS, "{token:#x}");
    }
    let kept: Vec<Partition> = slots
        .iter()
        .take(LOADER_SLOTS)
        .map(|&(_, partition)| partition)
        .collect();
    check_boot(&kept);
}

/// Starting a boot picks a bootable slot of the highest priority, spends
/// one of its tries unless it succeeded before, and leaves only it on
/// trial; the new attributes keep every bit outside the slot's state; and
/// `files`, looking for the first slot on trial with the booted token,
/// finds the one booted.
fn check_boot(kept: &[Partition]) {
    let before: Vec<Slot> = kept
        .iter()
        .map(|partition| Slot::from_attributes(partition.attributes))
        .collect();
    let mut states = before.clone();
    let highest = before
        .iter()
        .filter(|slot| slot.bootable())
        .map(|slot| slot.priority)
        .max();
    let Some(chosen) = adkos_gpt::start(&mut states) else {
        assert_eq!(highest, None);
        return;
    };
    let (was, now) = (before[chosen], states[chosen]);
    assert!(was.bootable() && Some(was.priority) == highest, "{was:?}");
    let expected = if was.successful {
        Slot {
            trying: false,
            ..was
        }
    } else {
        Slot {
            tries: was.tries - 1,
            trying: true,
            ..was
        }
    };
    assert_eq!(now, expected);
    for (index, (state, partition)) in states.iter().zip(kept).enumerate() {
        assert_eq!(state.trying, index == chosen && now.trying);
        let written = state.attributes(partition.attributes);
        assert_eq!(Slot::from_attributes(written), *state);
        assert_eq!(written & !STATE_BITS, partition.attributes & !STATE_BITS);
    }
    if now.trying {
        let token = kept[chosen].token();
        let confirmed = states
            .iter()
            .zip(kept)
            .position(|(state, partition)| state.trying && partition.token() == token);
        assert_eq!(confirmed, Some(chosen));
    }
}

/// The mode the loader reads is that of the first data partition, and a
/// disk without one is an install image.
fn check_data(table: &Table<'_>, partitions: &[(usize, Partition)]) {
    let first = partitions
        .iter()
        .find(|(_, partition)| partition.kind == DATA);
    let data = installed::data(table);
    match first {
        None => assert!(data.is_some_and(|data| data.missing && data.mode == Mode::Strict)),
        Some((_, partition)) => {
            let mode = Mode::from_attributes(partition.attributes);
            assert_eq!(
                data.map(|data| (data.missing, data.mode)),
                mode.map(|mode| (false, mode))
            );
        }
    }
}

fn check(data: &[u8]) {
    let Some((&[chosen, attribute], layout)) = data.split_first_chunk::<2>() else {
        return;
    };
    let mut disk = disk(layout);
    let last = disk.last_block();
    let mut buffer = vec![0; TABLE_BUFFER];
    let Some(mut table) = Table::load(&mut disk, &mut buffer) else {
        return;
    };
    let partitions = listed(&table);
    for (_, partition) in &partitions {
        assert!(
            partition.first <= partition.last && partition.last < last,
            "{partition:?}"
        );
        assert!(
            partition.first >= 2,
            "{partition:?} covers the protective MBR or the primary header"
        );
    }
    check_slots(&table, &partitions);
    check_data(&table, &partitions);
    for kind in KINDS {
        if let Some(sole) = table.sole(kind) {
            let others = partitions.iter().filter(|(_, other)| *other != sole);
            for (_, other) in others {
                assert!(
                    other.last < sole.first || sole.last < other.first,
                    "{sole:?} {other:?}"
                );
            }
        }
    }
    let index = usize::from(chosen) % MAX_COUNT;
    let attributes = u64::from(attribute) << 48;
    if !table.set(&mut disk, index, attributes) {
        return;
    }
    let tables = table_blocks(&disk);
    let stray = disk.written.difference(&tables).next();
    assert!(
        stray.is_none(),
        "a write at {stray:?} is outside {tables:?}"
    );
    for (_, partition) in &partitions {
        let inside = tables.range(partition.first..=partition.last).next();
        assert!(
            inside.is_none(),
            "{partition:?} covers table block {inside:?}"
        );
    }
    let mut buffer = vec![0; TABLE_BUFFER];
    let table = Table::load(&mut disk, &mut buffer).expect("the changed table reads back");
    let after = listed(&table);
    let expected: Vec<_> = partitions
        .iter()
        .map(|&(at, partition)| {
            let changed = if at == index {
                attributes
            } else {
                partition.attributes
            };
            (
                at,
                Partition {
                    attributes: changed,
                    ..partition
                },
            )
        })
        .collect();
    assert_eq!(after, expected);
}

fuzz_target!(|data: &[u8]| check(data));
