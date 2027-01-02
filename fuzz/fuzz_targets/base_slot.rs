//! The header of a base slot on a hostile disk, which the loader reads before
//! it checks any signature. The fuzzer's bytes are read as they are, and again
//! as a slot whose lengths the fuzzer chose. Reading must not panic, and the
//! parts of a header that is taken must lie in order, each from a block and as
//! long as the header says, inside the partition.
//!
//! The input is the partition's size in blocks (3 bytes), then the header.
#![no_main]

use adkos_bytes::{Fields, le};
use adkos_gpt::BLOCK;
use adkos_gpt::base_slot::{
    HEADER, INITRD_LEN_AT, KERNEL_AT, KERNEL_LEN_AT, LOADER_LEN_AT, MAGIC, Parts,
};
use libfuzzer_sys::fuzz_target;

fn check(header: &[u8], capacity: u64) {
    let Some(parts) = Parts::read(header, capacity) else {
        return;
    };
    assert!(header.starts_with(&MAGIC));
    assert_eq!(parts.kernel.start, KERNEL_AT);
    let length = |at| Fields::new(header).u64_le(at).unwrap();
    for (part, at) in [
        (&parts.kernel, KERNEL_LEN_AT),
        (&parts.initrd, INITRD_LEN_AT),
        (&parts.loader, LOADER_LEN_AT),
    ] {
        assert!(part.start.is_multiple_of(BLOCK), "{parts:?}");
        assert_eq!(part.len() as u64, length(at), "{parts:?}");
    }
    assert!(parts.kernel.end <= parts.initrd.start, "{parts:?}");
    assert!(parts.initrd.end <= parts.loader.start, "{parts:?}");
    assert!(!parts.loader.is_empty(), "{parts:?}");
    assert!(parts.loader.end as u64 <= capacity, "{parts:?}");
}

fuzz_target!(|data: &[u8]| {
    let Some((&[low, middle, high], header)) = data.split_first_chunk() else {
        return;
    };
    let capacity = u64::from(le::u32([low, middle, high, 0])) * BLOCK as u64;
    check(header, capacity);
    let Some(mut shaped) = header.first_chunk::<HEADER>().copied() else {
        return;
    };
    shaped[..MAGIC.len()].copy_from_slice(&MAGIC);
    check(&shaped, capacity);
});
