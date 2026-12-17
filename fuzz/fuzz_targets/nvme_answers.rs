//! Coverage: at least 60 code edges
//! What a hostile `NVMe` controller reports to the `nvme` driver: its
//! capabilities register, the last word of completion queue entries and its
//! `IDENTIFY` namespace data. The readers must not panic, and what they
//! accept must be what the specification allows and the driver can use:
//! queues of 2 to the driver's limit, a doorbell stride the specification
//! defines, a command done only in its own phase with its own identifier
//! and status 0, queue positions that stay inside the queue, and a namespace
//! of 512-byte sectors without metadata in a format it lists.
#![no_main]

use adkos_disk::nvme::{Capabilities, Completion, NAMESPACE_FIELDS, Position, namespace_sectors};
use libfuzzer_sys::fuzz_target;

const CHOSEN_BYTE: usize = 26;

fn check_capabilities(capabilities: u64, limit: u16) {
    let Some(read) = Capabilities::read(capabilities, limit) else {
        return;
    };
    let maximum = (capabilities & 0xffff) + 1;
    assert_eq!(u64::from(read.depth), maximum.min(u64::from(limit)));
    assert!(read.depth >= 2, "{read:?}");
    assert!((500..=255 * 500).contains(&read.timeout));
    assert!(read.stride.is_power_of_two() && (4..=4 << 15).contains(&read.stride));
}

fn check_completion(word: u32, phase: bool, expected: u16) {
    let completion = Completion::read(word, phase, expected);
    let mine = word & 0xffff == u32::from(expected) && word >> 17 == 0;
    match completion {
        Completion::Pending => assert_ne!(word >> 16 & 1 == 1, phase),
        Completion::Done => assert!(mine && (word >> 16 & 1 == 1) == phase),
        Completion::Failed => assert!(!mine && (word >> 16 & 1 == 1) == phase),
    }
}

fn check_positions(depth: u16, steps: u16) {
    let depth = depth.max(1);
    let mut position = Position::new();
    for step in 1..=u32::from(steps) {
        position.advance(depth);
        assert!(position.index < depth);
        assert_eq!(u32::from(position.index), step % u32::from(depth));
        assert_eq!(position.phase, (step / u32::from(depth)) % 2 == 0);
    }
}

fn check_namespace(identify: &[u8]) {
    let Some(sectors) = namespace_sectors(identify) else {
        return;
    };
    assert!(identify.len() > CHOSEN_BYTE && sectors > 0);
    assert_eq!(sectors.to_le_bytes(), identify[..8]);
    let formats = usize::from(identify[25]) + 1;
    let flbas = identify[26];
    let high = if formats > 16 {
        usize::from(flbas >> 5 & 3)
    } else {
        0
    };
    let chosen = usize::from(flbas & 0xf) | high << 4;
    assert!(formats <= 64 && chosen < formats);
    assert!(128 + 4 * chosen + 4 <= NAMESPACE_FIELDS.min(identify.len()));
    let format = &identify[128 + 4 * chosen..][..4];
    assert_eq!(format[2], 9);
    assert_eq!(format[..2], [0, 0], "a format with metadata");
}

fuzz_target!(|data: &[u8]| {
    let Some((head, identify)) = data.split_first_chunk::<17>() else {
        return;
    };
    let capabilities = u64::from_le_bytes(head[..8].try_into().unwrap());
    let limit = u16::from_le_bytes([head[8], head[9]]);
    let word = u32::from_le_bytes(head[10..14].try_into().unwrap());
    let expected = u16::from_le_bytes([head[14], head[15]]);
    check_capabilities(capabilities, limit);
    check_completion(word, head[16] & 1 == 1, expected);
    check_positions(limit % 1024, expected % 4096);
    check_namespace(identify);
});
