//! Coverage: at least 613 code edges
//! A hostile firmware memory map, as the loader hands it to the kernel: any
//! number of descriptors of any kind, which may overlap, touch or repeat,
//! and any pages the loader keeps for the kernel, which the firmware lists
//! as loader memory like every page the loader allocates. The loader turns
//! it into the kernel's map (`kernel_map`), and the kernel builds its frame
//! zones from that and hands frames out and takes them back. Nothing may
//! panic; the kernel's map must be sorted, merged and without overlaps, and
//! leave no kept page free or reclaimable; the free map must lie in free
//! memory; and no frame may be handed out twice, below 1 MiB, inside the
//! allocator's own free maps or inside memory that any descriptor says is not
//! free, no table outside the table zone, and no program frame within a guard.
//!
//! The input is a header byte (the number of descriptors), then 6 bytes per
//! descriptor (start page as 3 bytes, page count as 2 bytes, then a byte
//! whose low 3 bits give the kind and whose others how many 128-byte steps
//! the start lies past its page), then 5 bytes per kept range (start page as
//! 3 bytes, page count as 2 bytes) up to a zero count, then one byte per
//! allocator step.
#![no_main]

use std::collections::BTreeSet;
use std::ops::Range;

use adkos_bootinfo::{MemoryKind, MemoryRegion, PAGE_SIZE, kernel_map};
use adkos_kernel::{FrameAllocator, Plan, Use, ZONE_MAPS, Zones};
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

/// The firmware's descriptors, which list each kept range as loader memory,
/// and the kept ranges as `(start address, pages)`.
fn read_maps(data: &mut &[u8]) -> Option<(Vec<MemoryRegion>, Vec<(u64, u64)>)> {
    let count = take::<1>(data)?;
    let mut firmware = Vec::new();
    for _ in 0..count {
        let (start, pages, kind) = (take::<3>(data)?, take::<2>(data)?, take::<1>(data)?);
        firmware.push(MemoryRegion {
            start: start * PAGE_SIZE + (kind >> 3) * 128,
            pages,
            kind: KINDS[kind as usize % KINDS.len()],
        });
    }
    let mut kept = Vec::new();
    while let (Some(start), Some(pages)) = (take::<3>(data), take::<2>(data)) {
        if pages == 0 {
            break;
        }
        let start = start * PAGE_SIZE;
        firmware.push(MemoryRegion {
            start,
            pages,
            kind: MemoryKind::Bootloader,
        });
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

/// The kernel's pages are never free, nor memory the kernel may reclaim.
fn check_kept(map: &[MemoryRegion], kept: &[(u64, u64)]) {
    let reclaimable = [
        MemoryKind::Usable,
        MemoryKind::Bootloader,
        MemoryKind::AcpiReclaimable,
    ];
    for &(start, pages) in kept {
        let end = start + pages * PAGE_SIZE;
        for region in map
            .iter()
            .filter(|region| reclaimable.contains(&region.kind))
        {
            assert!(
                region.end() <= start || end <= region.start,
                "kept {start:#x}..{end:#x} left in {region:?}"
            );
        }
    }
}

/// Whether the frame at `address` may be handed out: inside memory the
/// firmware called free, and outside everything else.
fn allowed(address: u64, firmware: &[MemoryRegion], forbidden: &[Range<u64>]) -> bool {
    let frame = address..address + PAGE_SIZE;
    let overlaps = |range: &Range<u64>| range.start < frame.end && frame.start < range.end;
    address >= LOW_MEMORY
        && firmware.iter().any(|region| {
            region.kind == MemoryKind::Usable
                && region.start <= frame.start
                && frame.end <= region.end()
        })
        && !forbidden.iter().any(overlaps)
}

/// A table lies in the zone, and a program's frame a guard away from the
/// zone, the free maps and the memory the loader leaves the kernel.
fn check_guard(map: &[MemoryRegion], plan: &Plan, address: u64, purpose: Use) {
    assert_eq!(plan.tables.contains(&address), purpose == Use::Table);
    let away = |kept: Range<u64>| {
        address + PAGE_SIZE + plan.guard <= kept.start || address >= kept.end + plan.guard
    };
    assert!(
        purpose != Use::Program
            || away(plan.maps.start..plan.tables.end)
                && map
                    .iter()
                    .filter(|region| {
                        matches!(region.kind, MemoryKind::Kernel | MemoryKind::Bootloader)
                    })
                    .all(|region| away(region.start..region.end())),
        "program frame {address:#x} within the guard of {plan:?} in {map:?}"
    );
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
    check_kept(map, &kept);

    let Some(plan) = Plan::of(map) else {
        return;
    };
    let words = FrameAllocator::words(map).max(1);
    let mut free_maps = vec![0; words * ZONE_MAPS];
    let mut free_maps = free_maps.chunks_mut(words);
    let free_maps = std::array::from_fn(|_| free_maps.next().unwrap());
    let mut zones = Zones::new(map, free_maps, &plan);
    let mut forbidden: Vec<Range<u64>> = firmware
        .iter()
        .filter(|region| region.kind != MemoryKind::Usable)
        .map(|region| region.start..region.end())
        .collect();
    for page in plan.maps.clone().step_by(PAGE_SIZE as usize) {
        assert!(
            allowed(page, &firmware, &forbidden),
            "free map at {page:#x} from {firmware:?}"
        );
    }
    forbidden.push(plan.maps.clone());

    let mut taken = BTreeSet::new();
    for &step in data.iter().take(MOST_STEPS) {
        if step < 0xc0 || taken.is_empty() {
            let purpose = [Use::Program, Use::Kernel, Use::Table][usize::from(step) % 3];
            let Some(frame) = zones.allocate(purpose) else {
                continue;
            };
            let address = frame.address();
            assert!(
                allowed(address, &firmware, &forbidden),
                "frame {address:#x} handed out from {firmware:?} keeping {kept:?}"
            );
            check_guard(map, &plan, address, purpose);
            assert!(taken.insert(address), "frame {address:#x} handed out twice");
        } else {
            let index = usize::from(step) % taken.len();
            let address = *taken.iter().nth(index).unwrap();
            taken.remove(&address);
            zones.free(address);
        }
    }
});
