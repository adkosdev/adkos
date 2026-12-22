//! A hostile UEFI device path, as the loader reads it from firmware memory
//! to find the whole disk it was started from. After a first byte, the
//! fuzzer's bytes are a path, read as they are or repeated without end, so
//! that short inputs reach the bound too. Measuring it must end, must ask
//! only for node starts reached node by node and none past the bound, and a
//! length it gives must stop at an end node. The bytes split at `|` are then
//! a partition's path and the disks' paths: the disk chosen must be the
//! longest one whose path is a strict prefix of the partition's.
#![no_main]

use adkos_gpt::device_path::{self, MAX_LEN, Node};
use libfuzzer_sys::fuzz_target;

const HEADER: usize = 4;
const END: [u8; 2] = [0x7f, 0xff];
const SEPARATOR: u8 = b'|';

/// The header at `at` of `path`, if it fits, or of `path` repeated without
/// end if `repeated`.
fn header_at(path: &[u8], repeated: bool, at: usize) -> Option<[u8; HEADER]> {
    if !repeated {
        return path.get(at..at.checked_add(HEADER)?)?.try_into().ok();
    }
    if path.is_empty() {
        return None;
    }
    Some(core::array::from_fn(|index| {
        path[(at + index) % path.len()]
    }))
}

/// Measures the path and checks every offset asked for and the length given.
fn check_len(path: &[u8], repeated: bool) {
    let mut asked = Vec::new();
    let len = device_path::len(|at| {
        asked.push(at);
        header_at(path, repeated, at)
    });
    let mut expected = 0;
    for (step, &at) in asked.iter().enumerate() {
        assert_eq!(at, expected, "step {step} asked for {at}");
        assert!(at <= MAX_LEN, "asked for {at}");
        let Some(header) = header_at(path, repeated, at) else {
            assert_eq!((step + 1, len), (asked.len(), None));
            break;
        };
        match device_path::node(header) {
            Some(Node::Next(node)) => expected = at + node,
            Some(Node::End) => assert_eq!(len, Some(at)),
            None => assert_eq!(len, None),
        }
    }
    if let Some(len) = len {
        let end = header_at(path, repeated, len).expect("the end node is read");
        assert_eq!(end[..2], END);
    }
}

/// Whether `disk` is shorter than `partition` and equals its first bytes.
fn strict_prefix(disk: &[u8], partition: &[u8]) -> bool {
    disk.len() < partition.len() && disk.iter().zip(partition).all(|(a, b)| a == b)
}

/// The disk chosen for the partition is the longest strict prefix of its
/// path among the disks.
fn check_whole_disk(data: &[u8]) {
    let mut pieces = data.split(|&byte| byte == SEPARATOR);
    let Some(partition) = pieces.next() else {
        return;
    };
    let disks: Vec<&[u8]> = pieces.collect();
    let mut longest = None;
    for disk in &disks {
        if strict_prefix(disk, partition) && longest.is_none_or(|len| disk.len() > len) {
            longest = Some(disk.len());
        }
    }
    let chosen = device_path::whole_disk(partition, disks.iter().copied().enumerate());
    assert_eq!(chosen.map(|index| disks[index].len()), longest);
    if let Some(index) = chosen {
        assert!(strict_prefix(disks[index], partition));
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, path)) = data.split_first() else {
        return;
    };
    check_len(path, mode & 1 != 0);
    check_whole_disk(path);
});
