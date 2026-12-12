//! The partition table's limit, [`MAX_ENTRIES`] bytes of entries, driven to
//! the limit, ten times over it and to absurd values. The table comes from
//! the disk, so the count and size of its entries are whatever the disk
//! says.

use std::collections::BTreeMap;

use adkos_gpt::{
    BLOCK, Disk, Header, Layout, MAX_ENTRIES, SLOT, TABLE_BUFFER, Table, crc32, entry, seal,
};

/// The last block of the test disk.
const LAST: u64 = 4095;
/// Where the header's size, its CRC, the entry count and the entry size lie
/// (UEFI specification, "GPT Header").
const HEADER_SIZE_AT: usize = 12;
const HEADER_CRC_AT: usize = 16;
const COUNT_AT: usize = 80;
const ENTRY_SIZE_AT: usize = 84;

/// A disk in memory that counts its reads and writes.
#[derive(Default)]
struct MemoryDisk {
    blocks: BTreeMap<u64, [u8; BLOCK]>,
    reads: usize,
    writes: usize,
}

impl Disk for MemoryDisk {
    fn read(&mut self, block: u64, data: &mut [u8]) -> bool {
        self.reads = self.reads.saturating_add(1);
        let stored = self.blocks.get(&block).copied().unwrap_or([0; BLOCK]);
        block <= LAST && data.len() == BLOCK && {
            data.copy_from_slice(&stored);
            true
        }
    }

    fn write(&mut self, _: u64, _: &[u8]) -> bool {
        self.writes = self.writes.saturating_add(1);
        false
    }

    fn flush(&mut self) -> bool {
        true
    }

    fn last_block(&self) -> u64 {
        LAST
    }
}

impl MemoryDisk {
    /// Puts `entries` from block `at` on, a block at a time.
    fn put_entries(&mut self, at: u64, entries: &[u8]) {
        for (block, chunk) in (at..).zip(entries.chunks(BLOCK)) {
            let mut whole = [0; BLOCK];
            whole
                .iter_mut()
                .zip(chunk)
                .for_each(|(to, from)| *to = *from);
            self.blocks.insert(block, whole);
        }
    }
}

/// The primary layout of the test disk: the entries fill the blocks from 2
/// to the first usable one, exactly [`MAX_ENTRIES`] bytes.
fn primary() -> Layout {
    let blocks = u64::try_from(MAX_ENTRIES.div_ceil(BLOCK)).unwrap_or(u64::MAX);
    let first_usable = blocks.saturating_add(2);
    Layout {
        current: 1,
        alternate: LAST,
        first_usable,
        last_usable: LAST.saturating_sub(first_usable),
        entries: 2,
        disk: [9; 16],
    }
}

/// The backup layout of the test disk: the entries just after the last
/// usable block, the header on the last block.
fn backup() -> Layout {
    let primary = primary();
    Layout {
        current: LAST,
        alternate: 1,
        entries: primary.last_usable.saturating_add(1),
        ..primary
    }
}

/// A layout so large that only the size of its entries can refuse it.
fn vast() -> Layout {
    Layout {
        current: 1,
        alternate: 1 << 62,
        first_usable: 1 << 60,
        last_usable: 1 << 60,
        entries: 2,
        disk: [9; 16],
    }
}

/// [`MAX_ENTRIES`] bytes of entries whose last entry is a boot slot.
fn full_entries() -> Option<(Vec<u8>, usize)> {
    let mut entries = vec![0; MAX_ENTRIES];
    let mut block = [0; BLOCK];
    seal(&primary(), &mut block, &entries)?;
    let header = Header::parse(&block, 1)?;
    let last = usize::try_from(header.count).ok()?.checked_sub(1)?;
    entry(&mut entries, last, SLOT, [7; 16], (100, 200), 0)?;
    Some((entries, last))
}

/// `block` claiming `count` entries of `entry_size` bytes, with its CRC
/// made again, as anyone with the disk can.
fn claim(block: &[u8; BLOCK], count: u32, entry_size: u32) -> Option<[u8; BLOCK]> {
    let mut forged = *block;
    put_word(&mut forged, COUNT_AT, count)?;
    put_word(&mut forged, ENTRY_SIZE_AT, entry_size)?;
    put_word(&mut forged, HEADER_CRC_AT, 0)?;
    let size = u32::from_le_bytes(*forged.get(HEADER_SIZE_AT..)?.first_chunk()?);
    let crc = crc32(forged.get(..usize::try_from(size).ok()?)?);
    put_word(&mut forged, HEADER_CRC_AT, crc)?;
    Some(forged)
}

/// Writes `value` at `at` of `block`, little-endian.
fn put_word(block: &mut [u8; BLOCK], at: usize, value: u32) -> Option<()> {
    let field: &mut [u8; 4] = block.get_mut(at..)?.first_chunk_mut()?;
    *field = value.to_le_bytes();
    Some(())
}

/// A disk with both copies of a table of [`full_entries`], the primary
/// header replaced by `primary_header` when one is given.
fn disk_with(primary_header: Option<&[u8; BLOCK]>) -> Option<MemoryDisk> {
    let (entries, _) = full_entries()?;
    let mut disk = MemoryDisk::default();
    for layout in [primary(), backup()] {
        let mut block = [0; BLOCK];
        seal(&layout, &mut block, &entries)?;
        disk.blocks.insert(layout.current, block);
        disk.put_entries(layout.entries, &entries);
    }
    if let Some(header) = primary_header {
        disk.blocks.insert(1, *header);
    }
    Some(disk)
}

#[test]
fn a_table_of_max_entries_bytes_parses_and_loads() {
    let (entries, last) = full_entries().unwrap();
    let mut block = [0; BLOCK];
    seal(&primary(), &mut block, &entries).unwrap();
    let header = Header::parse(&block, 1).unwrap();
    assert_eq!(header.entries_len(), MAX_ENTRIES);
    assert!(header.entries_valid(&entries));
    assert_eq!(header.partition(&entries, last).unwrap().kind, SLOT);
    let mut disk = disk_with(None).unwrap();
    let mut buffer = vec![0; TABLE_BUFFER];
    let table = Table::load(&mut disk, &mut buffer).unwrap();
    assert_eq!(
        table.slots().map(|(index, _)| index).collect::<Vec<_>>(),
        [last]
    );
    assert_eq!(disk.writes, 0);
}

#[test]
fn ten_times_max_entries_bytes_are_neither_sealed_nor_parsed() {
    let ten_times = MAX_ENTRIES.saturating_mul(10);
    let mut block = [0xaa; BLOCK];
    assert_eq!(seal(&vast(), &mut block, &vec![0; ten_times]), None);
    assert_eq!(block, [0xaa; BLOCK]);
    seal(&vast(), &mut block, &vec![0; MAX_ENTRIES]).unwrap();
    let within = Header::parse(&block, 1).unwrap();
    assert_eq!(within.entries_len(), MAX_ENTRIES);
    for count in [
        within.count.saturating_add(1),
        within.count.saturating_mul(10),
    ] {
        let over = claim(&block, count, within.entry_size).unwrap();
        assert_eq!(Header::parse(&over, 1), None, "{count} entries");
    }
    let wider = claim(&block, within.count, within.entry_size.saturating_mul(16)).unwrap();
    assert_eq!(Header::parse(&wider, 1), None);
    assert_eq!(Header::parse(&block, 1), Some(within));
}

#[test]
fn a_header_claiming_u32_max_entries_is_refused_and_the_backup_loads() {
    let mut block = [0; BLOCK];
    seal(&vast(), &mut block, &vec![0; MAX_ENTRIES]).unwrap();
    let entry_size = Header::parse(&block, 1).unwrap().entry_size;
    for (count, size) in [
        (1_000_000, entry_size),
        (u32::MAX, entry_size),
        (u32::MAX, 1 << 31),
        (1, u32::MAX),
        (u32::MAX, u32::MAX),
    ] {
        let forged = claim(&block, count, size).unwrap();
        assert_eq!(Header::parse(&forged, 1), None, "{count} of {size}");
    }
    let (entries, last) = full_entries().unwrap();
    let mut primary_block = [0; BLOCK];
    seal(&primary(), &mut primary_block, &entries).unwrap();
    let hostile = claim(&primary_block, u32::MAX, entry_size).unwrap();
    let mut disk = disk_with(Some(&hostile)).unwrap();
    let mut buffer = vec![0; TABLE_BUFFER];
    let table = Table::load(&mut disk, &mut buffer).unwrap();
    assert_eq!(table.partition(last).unwrap().kind, SLOT);
    assert_eq!(table.partition(usize::MAX), None);
    let entry_blocks = MAX_ENTRIES.div_ceil(BLOCK);
    assert_eq!(disk.reads, entry_blocks.saturating_add(2));
    assert_eq!(disk.writes, 0);
}

#[test]
fn a_buffer_short_of_two_tables_of_max_entries_loads_nothing() {
    let mut disk = disk_with(None).unwrap();
    assert_eq!(TABLE_BUFFER, MAX_ENTRIES.saturating_mul(2));
    let mut short = vec![0; TABLE_BUFFER.saturating_sub(1)];
    assert!(Table::load(&mut disk, &mut short).is_none());
    let mut buffer = vec![0; TABLE_BUFFER];
    assert!(Table::load(&mut disk, &mut buffer).is_some());
}
