//! A hostile Devicetree: the blob a buggy or malicious firmware hands the
//! loader, which copies it for the kernel. The kernel's reader runs over the
//! fuzzer's bytes as they are, and over them laid after a valid header and
//! an empty reservation map, split into a structure block and a strings
//! block at a word the fuzzer's first two bytes pick, so most inputs reach
//! the tokens, the properties and the names they point to. It must not
//! panic, must end, and must keep at most its limit of devices, each with
//! registers of the device's size, aligned to it, that do not wrap or overlap.

#![no_main]

use adkos_kernel::devicetree::{MAX_VIRTIO_MMIO, read};
use libfuzzer_sys::fuzz_target;

const MAGIC: u32 = 0xd00d_feed;
const HEADER: usize = 40;
const RESERVATIONS: usize = 16;
/// The most the loader copies (`adkos_bootinfo::MAX_DEVICETREE`).
const MAX_SIZE: usize = 2 << 20;

/// The fuzzer's bytes after the first two as a version 17 blob: the
/// structure block from the start of the body to a word the first two bytes
/// pick, the strings block after it.
fn shaped(data: &[u8]) -> Vec<u8> {
    let pick = data.first().copied().map_or(0, usize::from) << 8
        | data.get(1).copied().map_or(0, usize::from);
    let body = data.get(2..).unwrap_or_default();
    let structure_size = (pick % (body.len() + 1)) & !3;
    let structure = HEADER + RESERVATIONS;
    let strings = structure + structure_size;
    let total = structure + body.len();
    let words = [
        MAGIC,
        total as u32,
        structure as u32,
        strings as u32,
        HEADER as u32,
        17,
        16,
        0,
        (body.len() - structure_size) as u32,
        structure_size as u32,
    ];
    let mut blob: Vec<u8> = words.iter().flat_map(|word| word.to_be_bytes()).collect();
    blob.resize(structure, 0);
    blob.extend_from_slice(body);
    blob
}

fn check(blob: &[u8]) {
    let Ok(platform) = read(blob, MAX_SIZE) else {
        return;
    };
    let devices = platform.virtio_mmio();
    assert!(devices.len() <= MAX_VIRTIO_MMIO);
    assert!(devices.iter().all(|device| device.size == 0x200));
    assert!(platform.uart.is_none_or(|uart| uart.size == 0x1000));
    let all: Vec<_> = devices.iter().chain(platform.uart.as_ref()).collect();
    for (index, device) in all.iter().enumerate() {
        let end = device.base.checked_add(device.size);
        assert!(device.size > 0 && end.is_some());
        assert!(device.base.is_multiple_of(device.size));
        for other in &all[..index] {
            assert!(device.base >= other.base + other.size || other.base >= end.unwrap_or(0));
        }
    }
}

fuzz_target!(|data: &[u8]| {
    check(data);
    check(&shaped(data));
});
