//! The volume's limits ([docs/limits.md](../../../docs/limits.md#storage))
//! at the limit, at ten times it and at the largest value of their type:
//! past a limit a call fails cleanly, writes nothing it should not, and the
//! volume works and mounts again afterwards.

extern crate std;

use std::collections::BTreeMap;
use std::string::String;
use std::vec::Vec;

use super::journal::{JOURNAL_MAGIC, checksum};
use super::{
    BITS, BLOCK, DESCRIPTOR, DESCRIPTORS, Device, Error, Fs, JOURNAL_START, Kind, MAX_BLOCKS,
    MAX_FILE, MAX_JOURNAL, MAX_NAME, MAX_TRANSACTION, superblock,
};

/// A disk of any size that keeps only the blocks written to it, the rest
/// reading as zeros, and fails every write past [`WRITES`].
#[derive(Default)]
struct Sparse {
    size: u64,
    written: BTreeMap<u64, [u8; BLOCK]>,
    writes: u64,
}

impl Device for &mut Sparse {
    fn read(&mut self, block: u64, data: &mut [u8; BLOCK]) -> bool {
        *data = self.written.get(&block).copied().unwrap_or([0; BLOCK]);
        block < self.size
    }

    fn write(&mut self, block: u64, data: &[u8; BLOCK]) -> bool {
        self.writes = self.writes.saturating_add(1);
        if self.writes > WRITES {
            return false;
        }
        let inside = block < self.size;
        if inside {
            self.written.insert(block, *data);
        }
        inside
    }

    fn flush(&mut self) -> bool {
        true
    }
}

fn sparse(size: u64) -> Sparse {
    Sparse {
        size,
        written: BTreeMap::new(),
        writes: 0,
    }
}

/// Writes a test disk takes before it fails them all: ten times what any
/// test here needs, so a volume that formats far past its limit fails
/// quickly instead of filling the host's memory.
const WRITES: u64 = 1 << 16;

/// Large enough that the journal takes its largest size.
const VOLUME: u64 = 16 * MAX_JOURNAL;

/// The volume still takes a file and reads it back after a remount.
fn still_works(disk: &mut Sparse) {
    let mut fs = Fs::mount(&mut *disk).unwrap();
    let file = fs.create("/after", Kind::File).unwrap();
    fs.write(file, b"still here").unwrap();
    let mut fs = Fs::mount(&mut *disk).unwrap();
    let (file, _, size) = fs.lookup("/after").unwrap();
    let mut back = [0; 16];
    assert_eq!(fs.read(file, 0, &mut back), Ok(10));
    assert_eq!((size, &back[..10]), (10, &b"still here"[..]));
    fs.remove("/after").unwrap();
}

#[test]
fn names_stop_cleanly_at_max_name() {
    let mut disk = sparse(VOLUME);
    let mut fs = Fs::format(&mut disk, VOLUME).unwrap();
    let longest: String = "n".repeat(MAX_NAME);
    fs.create(&std::format!("/{longest}"), Kind::File).unwrap();
    let absurd = if cfg!(miri) { 10_000 } else { 1_000_000 };
    for len in [MAX_NAME + 1, 10 * MAX_NAME, absurd] {
        let name = std::format!("/{}", "n".repeat(len));
        assert_eq!(fs.create(&name, Kind::File), Err(Error::BadName), "{len}");
        let looked_up = fs.lookup(&name).map(|_| ());
        assert!(
            matches!(looked_up, Err(Error::BadName | Error::NotFound)),
            "{len}"
        );
        assert_eq!(
            fs.rename(&std::format!("/{longest}"), &name),
            Err(Error::BadName)
        );
    }
    let deep = "/a".repeat(absurd);
    assert!(fs.lookup(&deep).is_err());
    assert!(fs.lookup(&std::format!("/{longest}")).is_ok());
    still_works(&mut disk);
}

#[test]
fn a_volume_past_max_blocks_is_refused_before_anything_is_written() {
    for blocks in [MAX_BLOCKS + 1, MAX_BLOCKS.saturating_mul(10), u64::MAX] {
        let mut disk = sparse(u64::MAX);
        assert_eq!(
            Fs::format(&mut disk, blocks).map(|_| ()),
            Err(Error::TooLarge)
        );
        assert!(disk.written.is_empty(), "{blocks}");
    }
}

/// A small volume whose superblock then claims `blocks`, `journal` blocks
/// of journal, on a device of `size` blocks.
fn forged(blocks: u64, journal: u64, size: u64) -> Sparse {
    let mut disk = sparse(VOLUME);
    Fs::format(&mut disk, VOLUME).unwrap();
    disk.size = size;
    let first = disk.written.get_mut(&0).unwrap();
    let inodes = superblock::inodes(first);
    superblock::set_geometry(first, blocks, inodes, journal);
    disk
}

#[test]
fn a_superblock_claiming_max_blocks_or_more_mounts_only_with_its_bounds() {
    let mut disk = forged(MAX_BLOCKS, MAX_JOURNAL, u64::MAX);
    let table = |blocks: u64| JOURNAL_START + MAX_JOURNAL + blocks.div_ceil(BITS);
    let root = disk.written[&table(VOLUME)];
    disk.written.insert(table(MAX_BLOCKS), root);
    assert_eq!(Fs::mount(&mut disk).map(|fs| fs.blocks()), Ok(MAX_BLOCKS));
    still_works(&mut disk);
    for blocks in [MAX_BLOCKS + 1, MAX_BLOCKS.saturating_mul(10), u64::MAX] {
        let mut disk = forged(blocks, MAX_JOURNAL, u64::MAX);
        let before = disk.written.clone();
        assert_eq!(Fs::mount(&mut disk).map(|_| ()), Err(Error::Corrupt));
        assert!(disk.written == before, "{blocks}");
    }
    let mut short = forged(MAX_BLOCKS, MAX_JOURNAL, VOLUME);
    assert_eq!(Fs::mount(&mut short).map(|_| ()), Err(Error::Corrupt));
}

#[test]
fn the_journal_never_passes_max_journal() {
    let mut disk = sparse(VOLUME);
    Fs::format(&mut disk, VOLUME).unwrap();
    assert_eq!(
        superblock::journal(disk.written.get(&0).unwrap()),
        MAX_JOURNAL
    );
    for journal in [MAX_JOURNAL + 1, MAX_JOURNAL * 10, u64::MAX] {
        let mut disk = forged(VOLUME, journal, VOLUME);
        assert_eq!(
            Fs::mount(&mut disk).map(|_| ()),
            Err(Error::Corrupt),
            "{journal}"
        );
    }
}

#[test]
fn a_write_of_ten_transactions_is_split_and_survives_a_remount() {
    let mut disk = sparse(VOLUME);
    let mut fs = Fs::format(&mut disk, VOLUME).unwrap();
    let file = fs.create("/big", Kind::File).unwrap();
    let transactions = if cfg!(miri) { 1 } else { 10 };
    let data: Vec<u8> = (0..=250)
        .cycle()
        .take(transactions * MAX_TRANSACTION * BLOCK + 1)
        .collect();
    fs.write(file, &data).unwrap();
    let mut fs = Fs::mount(&mut disk).unwrap();
    let mut back = std::vec![0; data.len()];
    assert_eq!(fs.read(file, 0, &mut back), Ok(data.len()));
    assert_eq!(back, data);
    still_works(&mut disk);
}

/// A fresh volume whose journal holds a transaction of `count` blocks going
/// home to the volume's last blocks, under a checksum that matches it for
/// a count up to ten times `MAX_TRANSACTION`, so that only the count can
/// stop its replay.
fn journaled(count: usize) -> Sparse {
    let mut disk = sparse(VOLUME);
    Fs::format(&mut disk, VOLUME).unwrap();
    let mut descriptor = [0; DESCRIPTOR];
    descriptor[..8].copy_from_slice(&JOURNAL_MAGIC);
    descriptor[16..20].copy_from_slice(&u32::try_from(count).unwrap().to_le_bytes());
    for (home, block) in descriptor[24..]
        .as_chunks_mut()
        .0
        .iter_mut()
        .zip(VOLUME.strict_sub((DESCRIPTOR / 8) as u64)..VOLUME)
    {
        *home = block.to_le_bytes();
    }
    let slots: Vec<[u8; BLOCK]> = (JOURNAL_START + DESCRIPTORS..)
        .take(count.min(10 * MAX_TRANSACTION))
        .map(|slot| disk.written.get(&slot).copied().unwrap_or([0; BLOCK]))
        .collect();
    let sum = checksum(&descriptor, slots.iter());
    descriptor[20..24].copy_from_slice(&sum.to_le_bytes());
    for (block, data) in (JOURNAL_START..).zip(descriptor.as_chunks::<BLOCK>().0) {
        disk.written.insert(block, *data);
    }
    disk
}

#[test]
fn a_journal_descriptor_past_max_transaction_is_never_replayed() {
    let mut disk = journaled(MAX_TRANSACTION);
    assert!(Fs::mount(&mut disk).unwrap().recovered());
    still_works(&mut disk);
    for count in [MAX_TRANSACTION + 1, 10 * MAX_TRANSACTION, u32::MAX as usize] {
        let mut disk = journaled(count);
        let before = disk.written.clone();
        assert!(!Fs::mount(&mut disk).unwrap().recovered(), "{count}");
        assert!(disk.written == before, "{count}");
        still_works(&mut disk);
    }
}

#[test]
fn files_stop_cleanly_at_max_file() {
    let mut disk = sparse(VOLUME);
    let mut fs = Fs::format(&mut disk, VOLUME).unwrap();
    let file = fs.create("/f", Kind::File).unwrap();
    fs.write(file, b"start").unwrap();
    for offset in [MAX_FILE, MAX_FILE.saturating_mul(10), u64::MAX] {
        assert_eq!(
            fs.write_at(file, offset, b"x"),
            Err(Error::TooLarge),
            "{offset}"
        );
        let mut buffer = [0; 8];
        assert_eq!(fs.read(file, offset, &mut buffer), Ok(0), "{offset}");
    }
    assert_eq!(fs.write_at(file, MAX_FILE - 1, b"xx"), Err(Error::TooLarge));
    let written = disk_blocks(&mut fs);
    fs.write_at(file, MAX_FILE - 1, b"z").unwrap();
    assert!(disk_blocks(&mut fs) <= written + 64);
    assert_eq!(fs.lookup("/f").map(|(_, _, size)| size), Ok(MAX_FILE));
    let mut last = [0; 8];
    assert_eq!(fs.read(file, MAX_FILE - 1, &mut last), Ok(1));
    assert_eq!(last[0], b'z');
    let mut back = [0; 8];
    assert_eq!(fs.read(file, 0, &mut back), Ok(8));
    assert_eq!(&back[..5], b"start");
    fs.remove("/f").unwrap();
    still_works(&mut disk);
}

fn disk_blocks(fs: &mut Fs<&mut Sparse>) -> usize {
    fs.device_mut().written.len()
}
