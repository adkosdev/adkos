//! Attack: `libs/gpt/src/proofs.rs::the_chosen_slot_is_bootable_and_highest`,
//! `libs/gpt/src/power_cuts.rs::a_cut_while_files_confirms_a_slot_keeps_a_table`

#![no_std]
#![forbid(unsafe_code)]

pub mod base_slot;
pub mod device_path;
pub mod installed;

use adkos_bytes::Fields;

pub const BLOCK: usize = 512;
pub const SLOT: [u8; 16] = *b"adkos-base-slot\0";
/// The partition type of an EFI system partition,
/// C12A7328-F81F-11D2-BA4B-00A0C93EC93B as GPT stores it.
pub const ESP: [u8; 16] = [
    0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b,
];
/// The partition type of an installed disk's staging partition; see
/// `docs/installer.md`.
pub const STAGING: [u8; 16] = *b"adkos-staging\0\0\0";
/// The partition type of an installed disk's data partition; see
/// `docs/installer.md`.
pub const DATA: [u8; 16] = *b"adkos-data\0\0\0\0\0\0";
/// The partition type of the zone a USB stick keeps boot reports in; see
/// `docs/boot/self-test.md`.
pub const REPORTS: [u8; 16] = *b"adkos-reports\0\0\0";
pub const MAX_ENTRIES: usize = 128 * 128;

const SIGNATURE: &[u8; 8] = b"EFI PART";
const REVISION: u32 = 0x0001_0000;
const HEADER: usize = 92;
const ENTRY: usize = 128;
const HEADER_SIZE: u32 = 92;
const ENTRY_SIZE: u32 = 128;
const PRIORITY: u32 = 48;
const TRIES: u32 = 52;
const SUCCESSFUL: u32 = 56;
const TRYING: u32 = 57;
const STATE: u64 = 0x3ff << PRIORITY;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub current: u64,
    pub alternate: u64,
    pub first_usable: u64,
    pub last_usable: u64,
    pub entries: u64,
    pub count: u32,
    pub entry_size: u32,
    size: u32,
    entries_crc: u32,
}

impl Header {
    #[must_use]
    pub fn parse(block: &[u8; BLOCK], at: u64) -> Option<Self> {
        let size = word(block, 12)?;
        let header = Self {
            current: long(block, 24)?,
            alternate: long(block, 32)?,
            first_usable: long(block, 40)?,
            last_usable: long(block, 48)?,
            entries: long(block, 72)?,
            count: word(block, 80)?,
            entry_size: word(block, 84)?,
            size,
            entries_crc: word(block, 88)?,
        };
        let valid = block[..8] == *SIGNATURE
            && word(block, 8)? == REVISION
            && header.laid_out_at(at)
            && word(block, 16)? == header_crc(block, size as usize);
        valid.then_some(header)
    }

    /// Whether the header's sizes and blocks are a table that `at` can hold:
    /// its entries sit outside the usable blocks, both copies fit around
    /// them, and the sizes are within what this reader takes.
    fn laid_out_at(&self, at: u64) -> bool {
        let Some(len) = (self.count as usize).checked_mul(self.entry_size as usize) else {
            return false;
        };
        let entry_size = self.entry_size as usize;
        (HEADER..=BLOCK).contains(&(self.size as usize))
            && self.current == at
            && self.alternate != at
            && self.first_usable <= self.last_usable
            && (self.entries >= 2 && self.entries < self.first_usable
                || self.entries > self.last_usable && self.entries < at)
            && self
                .room(at)
                .is_some_and(|room| len.div_ceil(BLOCK) as u64 <= room)
            && self.spares_both_copies(at, len)
            && entry_size >= ENTRY
            && entry_size.is_power_of_two()
            && len <= MAX_ENTRIES
    }

    /// Where the entries of the missing copy are written when this copy
    /// rebuilds it at `at`, pointing back to `alternate`.
    fn repaired_entries(&self, at: u64, alternate: u64) -> Option<u64> {
        if at < alternate {
            Some(2)
        } else {
            self.last_usable.checked_add(1)
        }
    }

    /// Whether this header, read at `at`, is the copy kept there by a disk
    /// whose other copy is at `alternate`: the primary, before it, with its
    /// entries before the usable blocks, or the backup after it with them
    /// after.
    fn is_copy_at(&self, at: u64, alternate: u64) -> bool {
        self.alternate == alternate
            && self.last_usable < at.max(alternate)
            && if at < alternate {
                self.entries < self.first_usable
            } else {
                self.entries > self.last_usable
            }
    }

    /// Whether the usable blocks leave room, at the start of the disk, for the
    /// protective MBR, the primary header and its entries, and at the end for
    /// the backup entries and header, so that writing a partition never
    /// overwrites a table even when only one copy was read.
    fn spares_both_copies(&self, at: u64, len: usize) -> bool {
        let blocks = len.div_ceil(BLOCK) as u64;
        let backup = at.max(self.alternate);
        blocks
            .checked_add(2)
            .is_some_and(|front| front <= self.first_usable)
            && self
                .last_usable
                .checked_add(blocks)
                .is_some_and(|end| end < backup)
    }

    /// The blocks between the entries and what follows them: the first usable
    /// block when they come before it, the header itself otherwise.
    fn room(&self, at: u64) -> Option<u64> {
        let end = if self.entries < self.first_usable {
            self.first_usable
        } else {
            at
        };
        end.checked_sub(self.entries)
    }

    #[must_use]
    pub const fn same_layout(&self, other: &Self) -> bool {
        self.first_usable == other.first_usable
            && self.last_usable == other.last_usable
            && self.count == other.count
            && self.entry_size == other.entry_size
    }

    #[must_use]
    pub const fn entries_len(&self) -> usize {
        (self.count as usize).saturating_mul(self.entry_size as usize)
    }

    #[must_use]
    pub fn entries_valid(&self, entries: &[u8]) -> bool {
        entries.len() == self.entries_len() && crc32(entries) == self.entries_crc
    }

    #[must_use]
    pub fn partition(&self, entries: &[u8], index: usize) -> Option<Partition> {
        let size = self.entry_size as usize;
        let entry = Fields::new(Fields::new(entries).bytes(index.checked_mul(size)?, ENTRY)?);
        let partition = Partition {
            kind: entry.array(0)?,
            unique: entry.array(16)?,
            first: entry.u64_le(32)?,
            last: entry.u64_le(40)?,
            attributes: entry.u64_le(48)?,
        };
        let inside = self.first_usable <= partition.first
            && partition.first <= partition.last
            && partition.last <= self.last_usable;
        (partition.kind != [0; 16] && inside).then_some(partition)
    }

    pub fn set_attributes(
        &mut self,
        block: &mut [u8; BLOCK],
        entries: &mut [u8],
        index: usize,
        attributes: u64,
    ) -> Option<()> {
        if !self.entries_valid(entries) {
            return None;
        }
        let at = index
            .checked_mul(self.entry_size as usize)?
            .checked_add(48)?;
        let field: &mut [u8; 8] = entries.get_mut(at..)?.first_chunk_mut()?;
        *field = attributes.to_le_bytes();
        self.reseal(block, entries);
        Some(())
    }

    /// This header's `block` moved to `current`, pointing to `alternate`
    /// and to entries at `entries`, with everything else kept.
    fn moved(
        &self,
        block: &[u8; BLOCK],
        current: u64,
        alternate: u64,
        entries: u64,
    ) -> [u8; BLOCK] {
        let mut moved = *block;
        moved[24..32].copy_from_slice(&current.to_le_bytes());
        moved[32..40].copy_from_slice(&alternate.to_le_bytes());
        moved[72..80].copy_from_slice(&entries.to_le_bytes());
        let crc = header_crc(&moved, self.size as usize);
        moved[16..20].copy_from_slice(&crc.to_le_bytes());
        moved
    }

    fn reseal(&mut self, block: &mut [u8; BLOCK], entries: &[u8]) {
        self.entries_crc = crc32(entries);
        block[88..92].copy_from_slice(&self.entries_crc.to_le_bytes());
        let crc = header_crc(block, self.size as usize);
        block[16..20].copy_from_slice(&crc.to_le_bytes());
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Partition {
    pub kind: [u8; 16],
    pub unique: [u8; 16],
    pub first: u64,
    pub last: u64,
    pub attributes: u64,
}

/// The bits of a boot token: the loader names the slot it booted with it and
/// `files` confirms only a trying slot with that token, so a trial mark left
/// by an earlier boot is never confirmed. 0 means the ESP files booted.
pub const TOKEN_BITS: u32 = 56;

impl Partition {
    /// Folds the unique partition GUID into a nonzero token of `TOKEN_BITS`.
    #[must_use]
    pub fn token(&self) -> u64 {
        let unique = Fields::new(&self.unique);
        let [low, high] = [0, 8].map(|at| unique.u64_le(at).unwrap_or(0));
        let token = (low ^ high) & ((1 << TOKEN_BITS) - 1);
        token.max(1)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Slot {
    pub priority: u8,
    pub tries: u8,
    pub successful: bool,
    pub trying: bool,
}

impl Slot {
    #[must_use]
    pub const fn from_attributes(attributes: u64) -> Self {
        Self {
            priority: ((attributes >> PRIORITY) & 0xf) as u8,
            tries: ((attributes >> TRIES) & 0xf) as u8,
            successful: (attributes >> SUCCESSFUL) & 1 == 1,
            trying: (attributes >> TRYING) & 1 == 1,
        }
    }

    #[must_use]
    pub const fn attributes(self, others: u64) -> u64 {
        (others & !STATE)
            | ((self.priority as u64 & 0xf) << PRIORITY)
            | ((self.tries as u64 & 0xf) << TRIES)
            | ((self.successful as u64) << SUCCESSFUL)
            | ((self.trying as u64) << TRYING)
    }

    #[must_use]
    pub const fn confirmed(self) -> Self {
        Self {
            successful: true,
            trying: false,
            ..self
        }
    }

    #[must_use]
    pub const fn bootable(self) -> bool {
        self.priority > 0 && (self.successful || self.tries > 0)
    }
}

#[must_use]
pub fn choose(slots: &[Slot]) -> Option<usize> {
    slots
        .iter()
        .enumerate()
        .filter(|(_, slot)| slot.bootable())
        .fold(
            None,
            |best: Option<(usize, u8)>, (index, slot)| match best {
                Some((_, priority)) if priority >= slot.priority => best,
                _ => Some((index, slot.priority)),
            },
        )
        .map(|(index, _)| index)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layout {
    pub current: u64,
    pub alternate: u64,
    pub first_usable: u64,
    pub last_usable: u64,
    pub entries: u64,
    pub disk: [u8; 16],
}

pub fn seal(layout: &Layout, block: &mut [u8; BLOCK], entries: &[u8]) -> Option<()> {
    let count = u32::try_from(entries.len() / ENTRY).ok()?;
    if !entries.len().is_multiple_of(ENTRY) || entries.len() > MAX_ENTRIES {
        return None;
    }
    block.fill(0);
    block[..8].copy_from_slice(SIGNATURE);
    block[8..12].copy_from_slice(&REVISION.to_le_bytes());
    block[12..16].copy_from_slice(&(HEADER_SIZE).to_le_bytes());
    block[24..32].copy_from_slice(&layout.current.to_le_bytes());
    block[32..40].copy_from_slice(&layout.alternate.to_le_bytes());
    block[40..48].copy_from_slice(&layout.first_usable.to_le_bytes());
    block[48..56].copy_from_slice(&layout.last_usable.to_le_bytes());
    block[56..72].copy_from_slice(&layout.disk);
    block[72..80].copy_from_slice(&layout.entries.to_le_bytes());
    block[80..84].copy_from_slice(&count.to_le_bytes());
    block[84..88].copy_from_slice(&(ENTRY_SIZE).to_le_bytes());
    block[88..92].copy_from_slice(&crc32(entries).to_le_bytes());
    let crc = crc32(&block[..HEADER]);
    block[16..20].copy_from_slice(&crc.to_le_bytes());
    Some(())
}

pub fn entry(
    entries: &mut [u8],
    index: usize,
    kind: [u8; 16],
    unique: [u8; 16],
    (first, last): (u64, u64),
    attributes: u64,
) -> Option<()> {
    let entry: &mut [u8; ENTRY] = entries
        .get_mut(index.checked_mul(ENTRY)?..)?
        .first_chunk_mut()?;
    entry.fill(0);
    entry[..16].copy_from_slice(&kind);
    entry[16..32].copy_from_slice(&unique);
    entry[32..40].copy_from_slice(&first.to_le_bytes());
    entry[40..48].copy_from_slice(&last.to_le_bytes());
    entry[48..56].copy_from_slice(&attributes.to_le_bytes());
    Some(())
}

#[must_use]
pub trait Disk {
    fn read(&mut self, block: u64, data: &mut [u8]) -> bool;
    fn write(&mut self, block: u64, data: &[u8]) -> bool;
    /// Makes every write so far durable: a disk with a volatile cache may
    /// land unflushed writes in any order, or not at all, when power is lost.
    fn flush(&mut self) -> bool;
    fn last_block(&self) -> u64;
}

pub const TABLE_BUFFER: usize = 2 * MAX_ENTRIES;

/// One copy of the table: its header, the block it was read from and its
/// entries, `header.entries_len()` bytes of the caller's buffer.
#[derive(Debug)]
struct Side<'a> {
    header: Header,
    block: [u8; BLOCK],
    entries: &'a mut [u8],
}

#[derive(Debug)]
pub struct Table<'a> {
    copies: [Option<Side<'a>>; 2],
}

impl<'a> Table<'a> {
    pub fn load(disk: &mut impl Disk, buffer: &'a mut [u8]) -> Option<Self> {
        let (primary, rest) = buffer.split_at_mut_checked(MAX_ENTRIES)?;
        let backup = rest.get_mut(..MAX_ENTRIES)?;
        let last = disk.last_block();
        let mut copies = [
            read_copy(disk, 1, last, primary),
            read_copy(disk, last, 1, backup),
        ];
        if let [Some(first), Some(second)] = &copies
            && !first.header.same_layout(&second.header)
        {
            copies[1] = None;
        }
        if let [Some(first), Some(second)] = &copies
            && first.entries != second.entries
        {
            copies[1] = None;
        }
        (copies[0].is_some() || copies[1].is_some()).then_some(Self { copies })
    }

    /// The table as its primary copy alone says it, also when the disk ends
    /// elsewhere than where that copy places the other, as after a disk is
    /// copied whole onto one of another size.
    pub fn primary(disk: &mut impl Disk, buffer: &'a mut [u8]) -> Option<Self> {
        let mut block = [0; BLOCK];
        if !disk.read(1, &mut block) {
            return None;
        }
        let alternate = Header::parse(&block, 1)?.alternate;
        let copy = read_copy(disk, 1, alternate, buffer)?;
        Some(Self {
            copies: [Some(copy), None],
        })
    }

    /// The table as its backup copy alone says it.
    pub fn backup(disk: &mut impl Disk, buffer: &'a mut [u8]) -> Option<Self> {
        let copy = read_copy(disk, disk.last_block(), 1, buffer)?;
        Some(Self {
            copies: [None, Some(copy)],
        })
    }

    fn first(&self) -> Option<(&Header, &[u8])> {
        self.copies
            .iter()
            .flatten()
            .next()
            .map(|copy| (&copy.header, &*copy.entries))
    }

    #[must_use]
    pub fn partition(&self, index: usize) -> Option<Partition> {
        let (header, entries) = self.first()?;
        header.partition(entries, index)
    }

    pub fn slots(&self) -> impl Iterator<Item = (usize, Partition)> + '_ {
        self.of_kind(SLOT)
    }

    /// The slot a boot with `token` started on trial, and its attributes
    /// once confirmed: the one slot whose token is `token`, when it is on
    /// trial. `None` for token 0 (the ESP files booted; no slot has it), for a slot already
    /// confirmed, and when no slot or more than one has the token, since a
    /// shared token does not say which one booted.
    #[must_use]
    pub fn confirmation(&self, token: u64) -> Option<(usize, u64)> {
        let mut named = self
            .slots()
            .filter(|(_, partition)| partition.token() == token);
        let (index, partition) = named.next()?;
        if named.next().is_some() {
            return None;
        }
        let slot = Slot::from_attributes(partition.attributes);
        slot.trying
            .then(|| (index, slot.confirmed().attributes(partition.attributes)))
    }

    /// The only partition of type `kind`, when there is exactly one and it
    /// overlaps no other partition.
    #[must_use]
    pub fn sole(&self, kind: [u8; 16]) -> Option<Partition> {
        let mut found = self.of_kind(kind);
        let (index, partition) = found.next()?;
        if found.next().is_some() {
            return None;
        }
        let count = self.first().map_or(0, |(header, _)| header.count as usize);
        let overlaps = (0..count)
            .filter(|&other| other != index)
            .filter_map(|other| self.partition(other))
            .any(|other| other.first <= partition.last && partition.first <= other.last);
        (!overlaps).then_some(partition)
    }

    /// The partitions of type `kind`, with their indices.
    pub fn of_kind(&self, kind: [u8; 16]) -> impl Iterator<Item = (usize, Partition)> + '_ {
        let count = self.first().map_or(0, |(header, _)| header.count as usize);
        (0..count).filter_map(move |index| {
            self.partition(index)
                .filter(|partition| partition.kind == kind)
                .map(|partition| (index, partition))
        })
    }

    /// Sets the attributes of partition `index` in both copies, one copy at
    /// a time with a flush after each, so a power cut leaves at least one
    /// copy whole. When only one copy is whole (the other was invalid, laid
    /// out differently or held other entries), the other is first rebuilt
    /// from it, with the change. Answers whether the copy read first took
    /// the change; when it did not, the other copy is left as it was.
    pub fn set(&mut self, disk: &mut impl Disk, index: usize, attributes: u64) -> bool {
        let mut written = None;
        for copy in self.copies.iter_mut().flatten() {
            let updated = copy
                .header
                .set_attributes(&mut copy.block, copy.entries, index, attributes)
                .is_some();
            written.get_or_insert(updated);
            if !updated {
                break;
            }
        }
        if written != Some(true) {
            return false;
        }
        let _ = self.repair(disk);
        let mut copies = self.copies.iter().flatten();
        let first = copies
            .next()
            .is_some_and(|copy| write_change(disk, copy, index));
        if first {
            for copy in copies {
                let _ = write_change(disk, copy, index);
            }
        }
        first
    }

    /// Writes the missing copy whole from the one that is, entries first,
    /// and flushes, so that a cut while the whole copy is then updated
    /// cannot lose both. A copy that cannot be written is left missing.
    fn repair(&mut self, disk: &mut impl Disk) -> bool {
        let (good, at, alternate) = match &self.copies {
            [Some(_), Some(_)] | [None, None] => return true,
            [None, Some(backup)] => (backup, 1, backup.header.current),
            [Some(primary), None] => (primary, primary.header.alternate, 1),
        };
        let Some(entries_at) = good.header.repaired_entries(at, alternate) else {
            return false;
        };
        let block = good.header.moved(&good.block, at, alternate, entries_at);
        let mut whole = [0; BLOCK];
        good.entries
            .chunks(BLOCK)
            .zip(entries_at..)
            .all(|(chunk, at)| {
                whole.fill(0);
                copy_into(&mut whole, chunk);
                disk.write(at, &whole)
            })
            && disk.flush()
            && disk.write(at, &block)
            && disk.flush()
    }
}

/// Writes the block of `copy`'s entries that holds entry `index`, then its
/// header, and flushes.
fn write_change(disk: &mut impl Disk, copy: &Side<'_>, index: usize) -> bool {
    write_entry_block(disk, copy, index)
        && disk.write(copy.header.current, &copy.block)
        && disk.flush()
}

/// Writes the block of `copy`'s entries that holds entry `index`.
fn write_entry_block(disk: &mut impl Disk, copy: &Side<'_>, index: usize) -> bool {
    let Some(offset) = index.checked_mul(copy.header.entry_size as usize) else {
        return false;
    };
    let block = offset / BLOCK;
    let Some(chunk) = copy.entries.chunks(BLOCK).nth(block) else {
        return false;
    };
    let mut whole = [0; BLOCK];
    copy_into(&mut whole, chunk);
    copy.header
        .entries
        .checked_add(block as u64)
        .is_some_and(|at| disk.write(at, &whole))
}

fn read_copy<'a>(
    disk: &mut impl Disk,
    at: u64,
    alternate: u64,
    buffer: &'a mut [u8],
) -> Option<Side<'a>> {
    let mut block = [0; BLOCK];
    if !disk.read(at, &mut block) {
        return None;
    }
    let header = Header::parse(&block, at).filter(|header| header.is_copy_at(at, alternate))?;
    let entries = buffer.get_mut(..header.entries_len())?;
    let mut whole = [0; BLOCK];
    for (index, chunk) in entries.chunks_mut(BLOCK).enumerate() {
        let at = header.entries.checked_add(index as u64)?;
        if !disk.read(at, &mut whole) {
            return None;
        }
        copy_into(chunk, &whole);
    }
    header.entries_valid(entries).then_some(Side {
        header,
        block,
        entries,
    })
}

#[expect(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "choose returns the index of a bootable slot, which has tries left unless it succeeded"
)]
pub fn start(slots: &mut [Slot]) -> Option<usize> {
    for slot in slots.iter_mut() {
        slot.trying = false;
    }
    let chosen = choose(slots)?;
    let slot = &mut slots[chosen];
    if !slot.successful {
        slot.tries -= 1;
        slot.trying = true;
    }
    Some(chosen)
}

/// The CRC-32 (IEEE 802.3) that the UEFI specification uses in GPT.
#[must_use]
pub fn crc32(bytes: &[u8]) -> u32 {
    crc32fast::hash(bytes)
}

/// The CRC of the first `size` bytes of a header block, taken with its own
/// CRC field zeroed.
fn header_crc(block: &[u8; BLOCK], size: usize) -> u32 {
    let mut copy = *block;
    copy[16..20].fill(0);
    crc32(copy.get(..size).unwrap_or(&copy))
}

/// Copies the start of `from` over the start of `to`, as far as the shorter
/// of the two goes.
fn copy_into(to: &mut [u8], from: &[u8]) {
    for (to, from) in to.iter_mut().zip(from) {
        *to = *from;
    }
}

fn word(bytes: &[u8], at: usize) -> Option<u32> {
    Fields::new(bytes).u32_le(at)
}

fn long(bytes: &[u8], at: usize) -> Option<u64> {
    Fields::new(bytes).u64_le(at)
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod power_cuts;

#[cfg(kani)]
mod proofs;
