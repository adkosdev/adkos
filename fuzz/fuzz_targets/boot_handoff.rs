//! A hostile firmware memory map, as the loader hands it to the kernel: any
//! number of descriptors of any kind, which may overlap, touch, repeat or
//! run past the end of memory, and any pages the loader keeps for the
//! kernel. The loader turns it into the kernel's map (`kernel_map`), and the
//! kernel builds its frame allocator from that and hands frames out and
//! takes them back. Nothing may panic, the kernel's map must be sorted,
//! merged and without overlaps, the free map must lie in free memory, and no frame may be handed out twice, below 1 MiB, inside the
//! allocator's own free map or inside memory that any descriptor says is not
//! free. The kept pages are the loader's, so the firmware lists them as
//! loader memory, which is never free either.
//!
//! The input is a header byte (the number of descriptors), then 6 bytes per
//! descriptor (start page as 3 bytes, page count as 2 bytes, kind), then 5
//! bytes per kept range (start page as 3 bytes, page count as 2 bytes) up to
//! a zero count, then one byte per allocator step.
#![no_main]

use std::collections::BTreeSet;
use std::ops::Range;

use adkos_bootinfo::{MemoryKind, MemoryRegion, PAGE_SIZE, kernel_map};
use adkos_kernel::FrameAllocator;
use libfuzzer_sys::fuzz_target;

const KINDS: [MemoryKind; 8] = [
    MemoryKind::Usable,
    MemoryKind::Kernel,
    MemoryKind::Bootloader,
    MemoryKind::AcpiReclaimable,
    MemoryKind::AcpiNonVolatile,
    MemoryKind::FirmwareRuntime,
    MemoryKind::Reserved,
    MemoryKind::Defective,
];
/// The kernel never hands out the first megabyte.
const LOW_MEMORY: u64 = 1 << 20;
/// Allocator steps a run takes, so that it stays fast.
const MOST_STEPS: usize = 256;

/// Reads `N` bytes from the front of `data`, little-endian into a `u64`.
fn take<const N: usize>(data: &mut &[u8]) -> Option<u64> {
    let (bytes, rest) = data.split_first_chunk::<N>()?;
    *data = rest;
    let mut wide = [0; 8];
    wide[..N].copy_from_slice(bytes);
    Some(u64::from_le_bytes(wide))
}

fn pages(start: u64, count: u64) -> Range<u64> {
    start * PAGE_SIZE..(start + count) * PAGE_SIZE
}

/// The firmware's descriptors and the kept ranges, as page ranges.
fn read_maps(data: &mut &[u8]) -> Option<(Vec<MemoryRegion>, Vec<(u64, u64)>)> {
    let count = take::<1>(data)?;
    let mut firmware = Vec::new();
    for _ in 0..count {
        let (start, pages, kind) = (take::<3>(data)?, take::<2>(data)?, take::<1>(data)?);
        firmware.push(MemoryRegion {
            start: start * PAGE_SIZE,
            pages,
            kind: KINDS[kind as usize % KINDS.len()],
        });
    }
    let mut kept = Vec::new();
    while let (Some(start), Some(pages)) = (take::<3>(data), take::<2>(data)) {
        if pages == 0 {
            break;
        }
        kept.push((start, pages));
    }
    Some((firmware, kept))
}

fn check_sorted_apart_and_merged(map: &[MemoryRegion]) {
    for pair in map.windows(2) {
        assert!(
            pair[0].end() <= pair[1].start,
            "unsorted or overlapping: {pair:?}"
        );
        assert!(
            !(pair[0].kind == pair[1].kind && pair[0].end() == pair[1].start),
            "not merged: {pair:?}"
        );
    }
    assert!(map.iter().all(|region| region.pages > 0));
}

/// Whether the frame at `address` may be handed out: inside memory the
/// firmware called free, and outside everything else.
fn allowed(address: u64, firmware: &[MemoryRegion], forbidden: &[Range<u64>]) -> bool {
    let frame = address..address + PAGE_SIZE;
    let inside = |range: &Range<u64>| range.start < frame.end && frame.start < range.end;
    address >= LOW_MEMORY
        && firmware.iter().any(|region| {
            region.kind == MemoryKind::Usable
                && region.start <= frame.start
                && frame.end <= region.end()
        })
        && !forbidden.iter().any(inside)
}

fuzz_target!(|data: &[u8]| {
    let mut data = data;
    let Some((firmware, kept)) = read_maps(&mut data) else {
        return;
    };
    let mut regions = firmware.clone();
    regions.resize(
        2 * firmware.len() + 2 * kept.len(),
        MemoryRegion {
            start: 0,
            pages: 0,
            kind: MemoryKind::Reserved,
        },
    );
    let len = kernel_map(&mut regions, firmware.len(), kept.iter().copied());
    let map = &regions[..len];
    check_sorted_apart_and_merged(map);

    let Some(storage) = FrameAllocator::storage(map) else {
        return;
    };
    let mut free_map = vec![0; FrameAllocator::words(map)];
    let mut allocator = FrameAllocator::new(map, &mut free_map, &storage);
    let mut forbidden: Vec<Range<u64>> = firmware
        .iter()
        .filter(|region| region.kind != MemoryKind::Usable)
        .map(|region| region.start..region.end())
        .collect();
    for &(start, count) in &kept {
        let kept = pages(start, count);
        forbidden.extend(
            firmware
                .iter()
                .filter(|region| region.kind == MemoryKind::Bootloader)
                .map(|region| kept.start.max(region.start)..kept.end.min(region.end()))
                .filter(|range| range.start < range.end),
        );
    }
    for page in storage.clone().step_by(PAGE_SIZE as usize) {
        assert!(
            allowed(page, &firmware, &forbidden),
            "free map at {page:#x} from {firmware:?}"
        );
    }
    forbidden.push(storage);

    let mut taken = BTreeSet::new();
    for &step in data.iter().take(MOST_STEPS) {
        if step < 0xc0 || taken.is_empty() {
            let Some(frame) = allocator.allocate() else {
                break;
            };
            let address = frame.address();
            assert!(
                allowed(address, &firmware, &forbidden),
                "frame {address:#x} handed out from {firmware:?} keeping {kept:?}"
            );
            assert!(taken.insert(address), "frame {address:#x} handed out twice");
        } else {
            let index = usize::from(step) % taken.len();
            let address = *taken.iter().nth(index).unwrap();
            taken.remove(&address);
            allocator.free_address(address);
        }
    }
});
