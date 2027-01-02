//! The slot table and a whole A/B update under power cuts.
//!
//! A disk with a volatile write cache loses power after a given number of
//! writes and flushes. Writes since the last flush sit in the cache, and at
//! the power loss each of them lands or not, as a mask picks; nothing flushed
//! is lost. Each block write lands whole or not at all; a torn physical
//! sector is the adkfs tests' concern. The tests walk every cut point with [`masks`] masks each:
//! a few by default, and every subset of up to eight cached writes in the
//! long run (`POWER_CUT_MASKS=256`, `cargo xtask nightly`).

#![expect(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    reason = "a test model over small disks, where the numbers cannot overflow"
)]

extern crate std;

use std::vec;
use std::vec::Vec;

use adkos_bytes::Fields;

use super::{BLOCK, Disk, Layout, SLOT, Slot, TABLE_BUFFER, Table, entry, seal, start};

const DISK: u64 = 4096;
const SLOT_BLOCKS: u64 = 64;
const SLOTS: [(u64, u64); 2] = [(64, 64 + SLOT_BLOCKS - 1), (1024, 1024 + SLOT_BLOCKS - 1)];
const TRIES: u8 = 3;
/// How many masks are tried at each cut, from `POWER_CUT_MASKS`: 256 tries
/// every subset of up to eight cached writes.
fn masks() -> u64 {
    std::env::var("POWER_CUT_MASKS")
        .ok()
        .and_then(|masks| masks.parse().ok())
        .unwrap_or(16)
}

#[derive(Clone)]
struct Cached {
    blocks: Vec<[u8; BLOCK]>,
    cache: Vec<(usize, [u8; BLOCK])>,
    ops_left: Option<usize>,
    ops: usize,
    mask: u64,
    down: bool,
}

impl Cached {
    /// Takes one write or flush off the budget; at zero, power is lost.
    fn spend(&mut self) -> bool {
        self.ops += 1;
        if self.down {
            return false;
        }
        match &mut self.ops_left {
            Some(0) => {
                let mask = self.mask;
                let cache = core::mem::take(&mut self.cache);
                for (index, (block, data)) in cache.into_iter().enumerate() {
                    if (mask >> (index % 64)) & 1 == 1 {
                        self.blocks[block] = data;
                    }
                }
                self.down = true;
                false
            }
            Some(left) => {
                *left -= 1;
                true
            }
            None => true,
        }
    }

    /// Power is back: what reached the platters is all there is.
    fn restore(&mut self) {
        self.cache.clear();
        self.ops_left = None;
        self.down = false;
    }
}

impl Disk for Cached {
    fn read(&mut self, block: u64, data: &mut [u8]) -> bool {
        let at = usize::try_from(block).unwrap();
        let cached = self.cache.iter().rev().find(|(b, _)| *b == at);
        match cached.map(|(_, d)| d).or_else(|| self.blocks.get(at)) {
            Some(stored) if !self.down => {
                data.copy_from_slice(&stored[..]);
                true
            }
            _ => false,
        }
    }

    fn write(&mut self, block: u64, data: &[u8]) -> bool {
        let at = usize::try_from(block).unwrap();
        if at >= self.blocks.len() || !self.spend() {
            return false;
        }
        let data: [u8; BLOCK] = data.try_into().unwrap();
        let mut seen = [0; BLOCK];
        self.read(block, &mut seen);
        if seen != data {
            self.cache.push((at, data));
        }
        true
    }

    fn flush(&mut self) -> bool {
        if !self.spend() {
            return false;
        }
        for (block, data) in core::mem::take(&mut self.cache) {
            self.blocks[block] = data;
        }
        true
    }

    fn last_block(&self) -> u64 {
        u64::try_from(self.blocks.len()).unwrap() - 1
    }
}

/// The loader's view of a disk: its block protocol flushes after each write.
struct Loader<'a>(&'a mut Cached);

impl Disk for Loader<'_> {
    fn read(&mut self, block: u64, data: &mut [u8]) -> bool {
        self.0.read(block, data)
    }

    fn write(&mut self, block: u64, data: &[u8]) -> bool {
        self.0.write(block, data) && self.0.flush()
    }

    fn flush(&mut self) -> bool {
        self.0.flush()
    }

    fn last_block(&self) -> u64 {
        self.0.last_block()
    }
}

/// A disk with a slot table on both ends: slot 0 confirmed with version 1,
/// slot 1 empty.
fn installed() -> Cached {
    installed_at(1)
}

/// [`installed`], with the empty slot at entry `second`.
fn installed_at(second: usize) -> Cached {
    let mut entries = vec![0; 128 * 128];
    let old = Slot {
        priority: 1,
        tries: 0,
        successful: true,
        trying: false,
    };
    entry(&mut entries, 0, SLOT, [1; 16], SLOTS[0], old.attributes(0)).unwrap();
    entry(&mut entries, second, SLOT, [2; 16], SLOTS[1], 0).unwrap();
    let mut disk = Cached {
        blocks: vec![[0; BLOCK]; usize::try_from(DISK).unwrap()],
        cache: Vec::new(),
        ops_left: None,
        ops: 0,
        mask: 0,
        down: false,
    };
    let last = DISK - 1;
    for (current, alternate, at) in [(1, last, 2), (last, 1, last - 32)] {
        let layout = Layout {
            current,
            alternate,
            first_usable: 34,
            last_usable: DISK - 34,
            entries: at,
            disk: [9; 16],
        };
        let mut header = [0; BLOCK];
        seal(&layout, &mut header, &entries).unwrap();
        disk.blocks[usize::try_from(current).unwrap()] = header;
        let from = usize::try_from(at).unwrap();
        for (chunk, block) in entries.chunks(BLOCK).zip(&mut disk.blocks[from..]) {
            block.copy_from_slice(chunk);
        }
    }
    assert!(write_image(&mut disk, 0, 1) && disk.flush());
    disk
}

fn slots(disk: &mut impl Disk) -> Option<[Slot; 2]> {
    let mut buffer = vec![0; TABLE_BUFFER];
    let table = Table::load(disk, &mut buffer)?;
    let mut found = [Slot::from_attributes(0); 2];
    for (index, partition) in table.slots() {
        found[index] = Slot::from_attributes(partition.attributes);
    }
    Some(found)
}

fn set(disk: &mut impl Disk, index: usize, slot: Slot) -> bool {
    let mut buffer = vec![0; TABLE_BUFFER];
    let Some(mut table) = Table::load(disk, &mut buffer) else {
        return false;
    };
    let others = table.partition(index).unwrap().attributes;
    table.set(disk, index, slot.attributes(others))
}

/// A slot image: every block carries the version and its own index, so a
/// half-written or mixed image is told apart, as the loader's signature
/// check would.
fn write_image(disk: &mut Cached, slot: usize, version: u64) -> bool {
    let (first, _) = SLOTS[slot];
    (0..SLOT_BLOCKS).all(|index| {
        let mut block = [0; BLOCK];
        block[..8].copy_from_slice(&version.to_le_bytes());
        block[8..16].copy_from_slice(&index.to_le_bytes());
        disk.write(first + index, &block)
    })
}

fn image(disk: &mut impl Disk, slot: usize) -> Option<u64> {
    let (first, _) = SLOTS[slot];
    let mut block = [0; BLOCK];
    let mut version = None;
    for index in 0..SLOT_BLOCKS {
        if !disk.read(first + index, &mut block) {
            return None;
        }
        let fields = Fields::new(&block);
        let found = fields.u64_le(0)?;
        let at = fields.u64_le(8)?;
        if at != index || found == 0 || version.is_some_and(|v| v != found) {
            return None;
        }
        version = Some(found);
    }
    version
}

/// Installs `version` into the slot not in use, as an update client would:
/// take the free slot out of the choice, write, flush, read
/// back, and only then give it the highest priority and its tries.
fn install(disk: &mut Cached, version: u64) -> bool {
    let Some(found) = slots(disk) else {
        return false;
    };
    let active = usize::from(found[1].priority > found[0].priority && found[1].successful);
    let free = 1 - active;
    let trial = Slot {
        priority: 2,
        tries: TRIES,
        successful: false,
        trying: false,
    };
    set(disk, free, Slot::from_attributes(0))
        && write_image(disk, free, version)
        && disk.flush()
        && image(disk, free) == Some(version)
        && set(
            disk,
            active,
            Slot {
                priority: 1,
                ..found[active]
            },
        )
        && set(disk, free, trial)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Boot {
    Booted { version: u64, confirmed: bool },
    NoTable,
    NoSlot,
    Cut,
}

/// One boot: the loader counts a try as `boot/src/slots.rs` does, refuses an
/// image that does not check and marks it unbootable unless it was confirmed,
/// and a version `healthy` calls good is confirmed as `files` does.
fn boot(disk: &mut Cached, healthy: impl Fn(u64) -> bool) -> Boot {
    let Some(mut found) = slots(disk) else {
        return if disk.down { Boot::Cut } else { Boot::NoTable };
    };
    loop {
        let before = found;
        let Some(chosen) = start(&mut found) else {
            return Boot::NoSlot;
        };
        for index in 0..2 {
            if found[index] != before[index] && !set(&mut Loader(disk), index, found[index]) {
                return Boot::Cut;
            }
        }
        let slot = found[chosen];
        let Some(version) = image(disk, chosen) else {
            if disk.down {
                return Boot::Cut;
            }
            let refused = Slot {
                priority: 0,
                trying: false,
                ..slot
            };
            found[chosen] = refused;
            if !slot.successful && !set(&mut Loader(disk), chosen, refused) {
                return Boot::Cut;
            }
            continue;
        };
        if slot.successful || !healthy(version) {
            return Boot::Booted {
                version,
                confirmed: slot.successful,
            };
        }
        if !set(disk, chosen, slot.confirmed()) || !disk.flush() {
            return Boot::Cut;
        }
        return Boot::Booted {
            version,
            confirmed: true,
        };
    }
}

const BOOTS: usize = TRIES as usize + 2;

/// Runs an update to version 2 and the boots after it, with power lost after
/// `cut` writes and flushes and `mask` picking which cached writes land; then
/// boots on with power until the machine settles. Answers every boot.
fn update_with_a_cut(cut: usize, mask: u64, healthy: impl Fn(u64) -> bool + Copy) -> Vec<Boot> {
    let mut disk = installed();
    disk.ops_left = Some(cut);
    disk.mask = mask;
    let mut boots = Vec::new();
    if install(&mut disk, 2) {
        for _ in 0..BOOTS {
            boots.push(boot(&mut disk, healthy));
            if disk.down {
                break;
            }
        }
    }
    disk.restore();
    for _ in 0..BOOTS {
        boots.push(boot(&mut disk, healthy));
    }
    boots
}

/// How many writes and flushes an update and its boots take without a cut.
fn uncut_ops(healthy: impl Fn(u64) -> bool + Copy) -> usize {
    let mut disk = installed();
    disk.ops = 0;
    assert!(install(&mut disk, 2));
    for _ in 0..BOOTS {
        boot(&mut disk, healthy);
    }
    disk.ops
}

/// After any cut, the machine always boots a whole image; it ends on the old
/// version confirmed or, when the new one is good, on either one confirmed.
fn check_every_cut(healthy: impl Fn(u64) -> bool + Copy, good_new: bool) {
    let ops = uncut_ops(healthy);
    let mut failures = Vec::new();
    for cut in 0..=ops {
        for mask in (0..masks()).chain([u64::MAX, 0x5555_5555_5555_5555]) {
            let boots = update_with_a_cut(cut, mask, healthy);
            let broken = boots
                .iter()
                .any(|boot| matches!(boot, Boot::NoTable | Boot::NoSlot));
            let settled = match boots.last() {
                Some(Boot::Booted {
                    version,
                    confirmed: true,
                }) => *version == 1 || good_new,
                _ => false,
            };
            if broken || !settled {
                failures.push((cut, mask, boots));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {} cuts break the update; first: cut {} mask {:#x}: {:?}",
        failures.len(),
        (ops + 1) * (masks() as usize + 2),
        failures[0].0,
        failures[0].1,
        failures[0].2
    );
}

#[test]
fn every_cut_in_an_update_to_a_good_version_boots_a_whole_image() {
    check_every_cut(|_| true, true);
}

#[test]
fn every_cut_in_an_update_to_a_broken_version_falls_back() {
    check_every_cut(|version| version == 1, false);
}

/// Without a cut, a good version is confirmed on its first boot and a broken
/// one gives way to the old after its tries.
#[test]
fn an_update_without_cuts_confirms_or_falls_back() {
    let new = Boot::Booted {
        version: 2,
        confirmed: true,
    };
    let trial = Boot::Booted {
        version: 2,
        confirmed: false,
    };
    let old = Boot::Booted {
        version: 1,
        confirmed: true,
    };
    let mut disk = installed();
    assert!(install(&mut disk, 2));
    assert_eq!(boot(&mut disk, |_| true), new);
    let mut disk = installed();
    assert!(install(&mut disk, 2));
    let boots: Vec<Boot> = (0..5).map(|_| boot(&mut disk, |v| v == 1)).collect();
    assert_eq!(boots, [trial, trial, trial, old, old]);
}

/// `files` confirms a slot with one `set`; a cut anywhere inside it, with any
/// cached writes landing, leaves a table, also when one copy was damaged
/// before and is rebuilt first.
#[test]
fn a_cut_while_files_confirms_a_slot_keeps_a_table() {
    for damaged in [None, Some(1), Some(DISK - 1)] {
        confirm_with_every_cut(damaged);
    }
}

fn confirm_with_every_cut(damaged: Option<u64>) {
    let trying = Slot {
        priority: 2,
        tries: 2,
        successful: false,
        trying: true,
    };
    let mut base = installed();
    assert!(set(&mut base, 1, trying) && base.flush());
    if let Some(header) = damaged {
        base.blocks[usize::try_from(header).unwrap()][88] ^= 1;
    }
    let mut probe = base.clone();
    probe.ops = 0;
    assert!(set(&mut probe, 1, trying.confirmed()));
    let mut lost = Vec::new();
    for cut in 0..=probe.ops {
        for mask in 0..masks() {
            let mut disk = base.clone();
            disk.ops_left = Some(cut);
            disk.mask = mask;
            set(&mut disk, 1, trying.confirmed());
            disk.restore();
            if slots(&mut disk).is_none() {
                lost.push((cut, mask));
            }
        }
    }
    assert!(
        lost.is_empty(),
        "no valid table after {} cuts with {damaged:?} damaged, e.g. {:?}",
        lost.len(),
        lost[0]
    );
}

/// Once the primary copy is damaged, a cut while the loader counts a try
/// must not lose the backup too.
#[test]
fn a_cut_while_the_loader_counts_a_try_on_a_damaged_primary_keeps_a_table() {
    let mut base = installed();
    base.blocks[1][88] ^= 1;
    assert!(slots(&mut base).is_some());
    let trial = Slot {
        priority: 2,
        tries: 3,
        successful: false,
        trying: false,
    };
    let mut probe = base.clone();
    probe.ops = 0;
    set(&mut Loader(&mut probe), 1, trial);
    let lost: Vec<usize> = (0..=probe.ops)
        .filter(|&cut| {
            let mut disk = base.clone();
            disk.ops_left = Some(cut);
            set(&mut Loader(&mut disk), 1, trial);
            disk.restore();
            slots(&mut disk).is_none()
        })
        .collect();
    assert!(
        lost.is_empty(),
        "a cut after {lost:?} of {} writes and flushes leaves no valid table",
        probe.ops
    );
}

/// A disk whose writes to `refused` blocks fail, as a bad sector does.
struct Refusing<'a> {
    disk: &'a mut Cached,
    refused: core::ops::RangeInclusive<u64>,
}

impl Disk for Refusing<'_> {
    fn read(&mut self, block: u64, data: &mut [u8]) -> bool {
        self.disk.read(block, data)
    }

    fn write(&mut self, block: u64, data: &[u8]) -> bool {
        !self.refused.contains(&block) && self.disk.write(block, data)
    }

    fn flush(&mut self) -> bool {
        self.disk.flush()
    }

    fn last_block(&self) -> u64 {
        self.disk.last_block()
    }
}

/// The loader changes the table several times through one loaded `Table`.
/// With the slots in different entry blocks, a cut that leaves the copies
/// with different entries, and a second cut during the next boot's changes,
/// still leave a whole copy.
#[test]
fn two_cuts_with_slots_in_different_entry_blocks_keep_a_table() {
    let second = BLOCK / 128;
    let trial = Slot {
        priority: 2,
        tries: 3,
        successful: false,
        trying: false,
    };
    let boot = |disk: &mut Cached| {
        let mut buffer = vec![0; TABLE_BUFFER];
        let Some(mut table) = Table::load(disk, &mut buffer) else {
            return;
        };
        for (index, bit) in [(0, 49), (second, 52)] {
            let attributes = table.partition(index).unwrap().attributes ^ (1 << bit);
            table.set(disk, index, attributes);
        }
    };
    let base = installed_at(second);
    let mut probe = base.clone();
    probe.ops = 0;
    set(&mut probe, second, trial);
    let mut lost = Vec::new();
    for first_cut in 0..=probe.ops {
        let mut cut_once = base.clone();
        cut_once.ops_left = Some(first_cut);
        cut_once.mask = u64::MAX;
        set(&mut cut_once, second, trial);
        cut_once.restore();
        let mut probe = cut_once.clone();
        probe.ops = 0;
        boot(&mut probe);
        for second_cut in 0..=probe.ops {
            for mask in [0, u64::MAX] {
                let mut disk = cut_once.clone();
                disk.ops_left = Some(second_cut);
                disk.mask = mask;
                boot(&mut disk);
                disk.restore();
                let mut buffer = vec![0; TABLE_BUFFER];
                if Table::load(&mut disk, &mut buffer).is_none() {
                    lost.push((first_cut, second_cut, mask));
                }
            }
        }
    }
    assert!(lost.is_empty(), "no valid table after {lost:?}");
}

/// A copy rebuilt from one with 256-byte entries keeps that layout, so the
/// table lists the same partitions before and after.
#[test]
fn a_rebuilt_copy_keeps_entries_of_256_bytes() {
    let mut disk = installed();
    let last = DISK - 1;
    let mut entries = vec![0; 64 * 256];
    entry(&mut entries, 0, SLOT, [1; 16], SLOTS[0], 0).unwrap();
    entry(&mut entries, 1, SLOT, [7; 16], SLOTS[1], 0).unwrap();
    let wide: Vec<u8> = entries
        .chunks(128)
        .take(64)
        .flat_map(|entry| entry.iter().copied().chain([0; 128]))
        .collect();
    let at = last - 32;
    let layout = Layout {
        current: last,
        alternate: 1,
        first_usable: 34,
        last_usable: DISK - 34,
        entries: at,
        disk: [9; 16],
    };
    let mut header = [0; BLOCK];
    seal(&layout, &mut header, &wide).unwrap();
    header[80..84].copy_from_slice(&64u32.to_le_bytes());
    header[84..88].copy_from_slice(&256u32.to_le_bytes());
    let crc = crate::header_crc(&header, 92);
    header[16..20].copy_from_slice(&crc.to_le_bytes());
    disk.blocks[usize::try_from(last).unwrap()] = header;
    for (chunk, block) in wide
        .chunks(BLOCK)
        .zip(&mut disk.blocks[usize::try_from(at).unwrap()..])
    {
        block.copy_from_slice(chunk);
    }
    disk.blocks[1] = [0; BLOCK];
    let listed = |disk: &mut Cached| {
        let mut buffer = vec![0; TABLE_BUFFER];
        let table = Table::load(disk, &mut buffer).unwrap();
        table.slots().map(|(index, _)| index).collect::<Vec<_>>()
    };
    let before = listed(&mut disk);
    assert_eq!(before, [0, 1]);
    assert!(set(&mut disk, 0, Slot::from_attributes(0).confirmed()));
    disk.blocks[usize::try_from(last).unwrap()] = [0; BLOCK];
    assert_eq!(
        listed(&mut disk),
        before,
        "the rebuilt primary lists other partitions"
    );
}

/// A damaged copy that cannot be rewritten, as on a bad sector, does not
/// stop a change to the whole copy, and the table still loads.
#[test]
fn a_copy_that_cannot_be_rebuilt_leaves_the_other_changed() {
    let mut disk = installed();
    disk.blocks[1][88] ^= 1;
    let confirmed = Slot {
        priority: 2,
        tries: 0,
        successful: true,
        trying: false,
    };
    let mut refusing = Refusing {
        disk: &mut disk,
        refused: 1..=33,
    };
    assert!(set(&mut refusing, 1, confirmed));
    assert_eq!(slots(&mut disk).unwrap()[1], confirmed);
}
