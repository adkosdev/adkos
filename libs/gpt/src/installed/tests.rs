extern crate std;

use core::ops::Range;
use std::vec;
use std::vec::Vec;

use super::{
    ALIGN, Data, KINDS, Mode, PARTITIONS, Part, TABLE, data, protective_mbr, rest, seal, table,
    unique,
};
use crate::{BLOCK, Disk, Header, TABLE_BUFFER, Table};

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

    fn flush(&mut self) -> bool {
        true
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
    assert_eq!(blocks, 20480 + 50 + 33);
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
fn an_installer_erases_34_blocks_at_each_end() {
    assert_eq!(super::ENDS, 34);
}

#[test]
fn a_disk_too_small_for_its_tables_is_refused() {
    let entries = [0; TABLE];
    let mut disk = memory(40);
    assert_eq!(seal(&mut disk, &entries, [0; 16]), None);
}

#[test]
fn a_disk_smaller_than_its_partitions_is_refused() {
    let mut entries = [0; TABLE];
    let (_, blocks) = table(&mut entries, &parts([8, 8, 8, 8, 8])).unwrap();
    let mut disk = memory(blocks - 1);
    assert_eq!(seal(&mut disk, &entries, [0; 16]), None);
    assert!(disk.0.iter().all(|&byte| byte == 0));
}

#[test]
fn the_backup_table_ends_the_disk_and_reads_back_alone() {
    let mut entries = [0; TABLE];
    let (starts, blocks) = table(&mut entries, &parts([8, 8, 8, 8, 8])).unwrap();
    let mut disk = memory(blocks + 1000);
    seal(&mut disk, &entries, *b"disk-guid-123456").unwrap();
    let last = blocks + 999;
    let mut block = [0; BLOCK];
    assert!(disk.read(last, &mut block));
    let backup = Header::parse(&block, last).unwrap();
    assert_eq!(
        (
            backup.alternate,
            backup.entries,
            backup.first_usable,
            backup.last_usable
        ),
        (1, last - 32, 34, last - 33)
    );
    assert!(disk.write(1, &[0; BLOCK]));
    let mut buffer = vec![0; TABLE_BUFFER];
    let read = Table::load(&mut disk, &mut buffer).unwrap();
    assert_eq!(read.partition(4).unwrap().first, starts[4]);
}

#[test]
fn the_protective_mbr_covers_the_disk_as_far_as_32_bits_reach() {
    let mbr = protective_mbr(1000);
    assert_eq!(
        &mbr[446..462],
        &[
            0, 0, 2, 0, 0xee, 0xff, 0xff, 0xff, 1, 0, 0, 0, 0xe8, 3, 0, 0
        ]
    );
    assert_eq!(&mbr[510..], &[0x55, 0xaa]);
    let huge = protective_mbr(u64::from(u32::MAX) + 5);
    assert_eq!(&huge[458..462], &[0xff; 4]);
}

#[test]
fn the_data_partition_takes_the_rest_of_the_disk() {
    let disk = 1 << 20;
    let data = rest(disk, [100, 3000, 3000, 8192]).unwrap();
    let mut entries = [0; TABLE];
    let (_, blocks) = table(&mut entries, &parts([100, 3000, 3000, 8192, data])).unwrap();
    assert_eq!(blocks, disk);
    assert_eq!(rest(20480 + 33, [100, 3000, 3000, 8192]), None);
}

#[test]
fn an_install_image_lays_out_only_its_first_partitions() {
    let mut entries = [0; TABLE];
    let all = parts([100, 200, 200, 50, 300]);
    let (whole, _) = table(&mut entries, &all).unwrap();
    let (image, blocks) = table(&mut entries, all.get(..2).unwrap()).unwrap();
    assert_eq!(image.get(..2), whole.get(..2));
    assert_eq!(image.get(2..), Some(&[0; 3][..]));
    assert!(blocks < whole[2]);
    assert_eq!(table(&mut entries, &[]), None);
    let too_many = [all[0]; PARTITIONS + 1];
    assert_eq!(table(&mut entries, &too_many), None);
}

#[test]
fn a_unique_guid_is_marked_random() {
    let guid = unique([0xff; 16]);
    assert_eq!(guid[7], 0x4f);
    assert_eq!(guid[8], 0xbf);
    assert_eq!(unique([0; 16])[7..9], [0x40, 0x80]);
}

#[test]
fn a_mode_reads_back_and_an_unknown_one_is_refused() {
    for mode in Mode::ALL {
        assert_eq!(Mode::from_attributes(mode.attributes() | 1), Some(mode));
    }
    let marks: Vec<_> = Mode::ALL.iter().filter_map(|mode| mode.mark()).collect();
    assert_eq!(marks.len().saturating_add(1), Mode::ALL.len());
    for (at, mark) in marks.iter().enumerate() {
        assert!(
            marks
                .iter()
                .skip(at.saturating_add(1))
                .all(|other| other != mark)
        );
    }
    assert_eq!(Mode::Strict.attributes(), 0);
    assert_eq!(Mode::Strict.mark(), None);
    for mode in Mode::ALL {
        assert_eq!(Mode::from_value(mode.value()), Some(mode));
    }
    assert_eq!(Mode::from_value(255), None);
    assert_eq!(Mode::from_attributes(3 << 48), None);
    assert_eq!(Mode::from_attributes(1 << 63), None);
}

#[test]
fn the_data_partition_names_the_mode_or_its_absence() {
    let read = |parts: &[Part]| {
        let mut entries = [0; TABLE];
        let (_, blocks) = table(&mut entries, parts).unwrap();
        let mut disk = memory(blocks);
        seal(&mut disk, &entries, [1; 16]).unwrap();
        let mut buffer = vec![0; TABLE_BUFFER];
        data(&Table::load(&mut disk, &mut buffer).unwrap())
    };
    let mut all = parts([8; PARTITIONS]);
    let strict = Data {
        missing: false,
        mode: Mode::Strict,
    };
    assert_eq!(read(&all), Some(strict));
    all[4].attributes = Mode::NoIommu.attributes();
    let no_iommu = Data {
        mode: Mode::NoIommu,
        ..strict
    };
    assert_eq!(read(&all), Some(no_iommu));
    all[4].attributes = 7 << 48;
    assert_eq!(read(&all), None);
    let image = Data {
        missing: true,
        ..strict
    };
    assert_eq!(read(&all[..2]), Some(image));
}
