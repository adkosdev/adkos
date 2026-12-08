extern crate std;

use core::ops::Range;
use std::vec;
use std::vec::Vec;

use super::{ALIGN, KINDS, PARTITIONS, Part, TABLE, seal, table};
use crate::{BLOCK, Disk, TABLE_BUFFER, Table};

struct Memory(Vec<u8>);

fn bytes(block: u64, len: usize) -> Option<Range<usize>> {
    let start = usize::try_from(block).ok()?.checked_mul(BLOCK)?;
    Some(start..start.checked_add(len)?)
}

impl Disk for Memory {
    fn read(&mut self, block: u64, data: &mut [u8]) -> bool {
        let stored = bytes(block, data.len()).and_then(|range| self.0.get(range));
        stored.map(|stored| data.copy_from_slice(stored)).is_some()
    }

    fn write(&mut self, block: u64, data: &[u8]) -> bool {
        let range = bytes(block, data.len());
        let stored = range.and_then(|range| self.0.get_mut(range));
        stored.map(|stored| stored.copy_from_slice(data)).is_some()
    }

    fn last_block(&self) -> u64 {
        u64::try_from(self.0.len() / BLOCK)
            .unwrap()
            .checked_sub(1)
            .unwrap()
    }
}

fn memory(blocks: u64) -> Memory {
    Memory(vec![0; bytes(blocks, 0).unwrap().start])
}

fn parts(sizes: [u64; PARTITIONS]) -> [Part; PARTITIONS] {
    core::array::from_fn(|index| Part {
        blocks: sizes[index],
        unique: [u8::try_from(index).unwrap(); 16],
        attributes: u64::try_from(index).unwrap(),
    })
}

#[test]
fn partitions_follow_each_other_on_aligned_starts() {
    let mut entries = [0; TABLE];
    let (starts, blocks) = table(&mut entries, &parts([100, 3000, 3000, 8192, 50])).unwrap();
    assert_eq!(starts, [2048, 4096, 8192, 12288, 20480]);
    assert_eq!(blocks, 22528 + 33);
}

#[test]
fn an_empty_or_overflowing_partition_is_refused() {
    let mut entries = [0; TABLE];
    assert_eq!(table(&mut entries, &parts([1, 1, 0, 1, 1])), None);
    assert_eq!(table(&mut entries, &parts([1, 1, 1, 1, u64::MAX])), None);
}

#[test]
fn a_sealed_disk_reads_back_with_its_partitions() {
    let mut entries = [0; TABLE];
    let (starts, blocks) = table(&mut entries, &parts([8, 8, 8, 8, 8])).unwrap();
    let mut disk = memory(blocks);
    seal(&mut disk, &entries, *b"disk-guid-123456").unwrap();
    assert_eq!(disk.0.get(450), Some(&0xee));
    assert_eq!(disk.0.get(510..512), Some(&[0x55, 0xaa][..]));
    let mut buffer = vec![0; TABLE_BUFFER];
    let read = Table::load(&mut disk, &mut buffer).unwrap();
    for (index, kind) in KINDS.into_iter().enumerate() {
        let partition = read.partition(index).unwrap();
        assert_eq!(partition.kind, kind);
        assert_eq!(
            (partition.first, partition.last),
            (starts[index], starts[index].checked_add(7).unwrap())
        );
        assert_eq!(partition.first % ALIGN, 0);
    }
}

#[test]
fn a_disk_too_small_for_its_tables_is_refused() {
    let entries = [0; TABLE];
    let mut disk = memory(40);
    assert_eq!(seal(&mut disk, &entries, [0; 16]), None);
}
