//! A hostile Devicetree: the blob a buggy or malicious firmware hands the
//! loader, which copies it for the kernel. The kernel's reader runs over the
//! fuzzer's bytes as they are, and over them laid after a valid header whose
//! offsets and sizes the fuzzer's first bytes pick, so most inputs reach the
//! structure and strings blocks. It must not panic, must end, and must keep
//! at most its limit of devices, each with registers that do not wrap.

#![no_main]

use adkos_kernel::devicetree::{MAX_VIRTIO_MMIO, read};
use libfuzzer_sys::fuzz_target;

const MAGIC: u32 = 0xd00d_feed;
const HEADER: usize = 40;

/// The fuzzer's bytes after a Devicetree header: the offsets of the
/// structure and strings blocks and their sizes come from the first bytes,
/// inside the blob.
fn shaped(data: &[u8]) -> Vec<u8> {
    let body = data.get(4..).unwrap_or_default();
    let total = HEADER + body.len();
    let pick = |index: usize| usize::from(data.get(index).copied().unwrap_or(0));
    let structure = HEADER + pick(0) % (body.len() + 1);
    let strings = HEADER + pick(1) % (body.len() + 1);
    let words = [
        MAGIC,
        total as u32,
        structure as u32,
        strings as u32,
        HEADER as u32,
        17,
        16,
        0,
        (total - strings) as u32,
        (total - structure) as u32,
    ];
    let mut blob: Vec<u8> = words.iter().flat_map(|word| word.to_be_bytes()).collect();
    blob.extend_from_slice(body);
    blob
}

fn check(blob: &[u8]) {
    let Ok(platform) = read(blob, blob.len()) else {
        return;
    };
    let devices = platform.virtio_mmio();
    assert!(devices.len() <= MAX_VIRTIO_MMIO);
    for device in devices.iter().chain(platform.uart.as_ref()) {
        assert!(device.size > 0 && device.base.checked_add(device.size).is_some());
    }
}

fuzz_target!(|data: &[u8]| {
    check(data);
    check(&shaped(data));
});
