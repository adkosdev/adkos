//! Attack: `kernel/src/memory.rs::large_runs_are_aligned_free_and_taken_whole`

use core::ops::Range;

use adkos_bootinfo::{MemoryKind, MemoryRegion, PAGE_SIZE};

pub const FRAME_SIZE: usize = 4096;
/// Frames in one large page (2 MiB on `x86_64`).
pub const LARGE_FRAMES: usize = 512;
const _: () = assert!(FRAME_SIZE as u64 == PAGE_SIZE);
/// Never handed out: firmware and the processor start code live here, and
/// every page table entry that maps nothing points at frame 0 (L1TF).
const LOW_MEMORY: u64 = 1 << 20;
const FOUR_GIB: u64 = 1 << 32;
const BITS: u64 = u64::BITS as u64;
pub(crate) const WORD_BYTES: u64 = size_of::<u64>() as u64;
const LARGE_WORDS: usize = LARGE_FRAMES / u64::BITS as usize;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MemorySummary {
    pub usable: u64,
    /// The usable bytes at or above 4 GiB.
    pub above_4g: u64,
    pub reclaimable: u64,
    pub regions: usize,
}

impl MemorySummary {
    #[must_use]
    pub fn of(regions: &[MemoryRegion]) -> Self {
        regions.iter().fold(Self::default(), |summary, region| {
            let (usable, reclaimable) = match region.kind {
                MemoryKind::Usable => (region.bytes(), 0),
                MemoryKind::Bootloader | MemoryKind::AcpiReclaimable => (0, region.bytes()),
                _ => (0, 0),
            };
            let above_4g = if usable == 0 {
                0
            } else {
                region.end().saturating_sub(region.start.max(FOUR_GIB))
            };
            Self {
                usable: summary.usable.saturating_add(usable),
                above_4g: summary.above_4g.saturating_add(above_4g),
                reclaimable: summary.reclaimable.saturating_add(reclaimable),
                regions: summary.regions.saturating_add(1),
            }
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Frame(u64);

impl Frame {
    #[must_use]
    pub const fn address(&self) -> u64 {
        self.0
    }
}

#[derive(Debug)]
pub struct FrameAllocator<'a> {
    free_map: &'a mut [u64],
    free: usize,
    next_word: usize,
}

impl<'a> FrameAllocator<'a> {
    /// Usable memory for a free map of [`Self::words`] words.
    #[cfg(test)]
    pub(crate) fn storage(regions: &[MemoryRegion]) -> Option<Range<u64>> {
        let bytes = words_for(regions).checked_mul(WORD_BYTES)?;
        let size = bytes.div_ceil(PAGE_SIZE).checked_mul(PAGE_SIZE)?;
        usable(regions).find_map(|range| {
            let end = range.start.checked_add(size)?;
            (end <= range.end).then_some(range.start..end)
        })
    }

    #[must_use]
    pub fn words(regions: &[MemoryRegion]) -> usize {
        usize::try_from(words_for(regions)).unwrap_or(usize::MAX)
    }

    /// Gives the free map back, so host tests can keep it without leaking.
    #[cfg(test)]
    pub(crate) fn into_map(self) -> &'a mut [u64] {
        self.free_map
    }

    /// An allocator with no free frame, for frames [`Self::give`] hands it.
    pub(crate) fn empty(free_map: &'a mut [u64]) -> Self {
        free_map.fill(0);
        Self {
            free_map,
            free: 0,
            next_word: 0,
        }
    }

    pub fn new(regions: &[MemoryRegion], free_map: &'a mut [u64], storage: &Range<u64>) -> Self {
        let mut allocator = Self::empty(free_map);
        for range in usable(regions) {
            let before = range.start..range.end.min(storage.start).max(range.start);
            let after = range.start.max(storage.end).min(range.end)..range.end;
            allocator.release_range(&before);
            allocator.release_range(&after);
        }
        allocator
    }

    #[must_use]
    pub const fn free_frames(&self) -> usize {
        self.free
    }

    pub fn allocate(&mut self) -> Option<Frame> {
        if self.free == 0 {
            return None;
        }
        let start = self.next_word.min(self.free_map.len());
        let (before, after) = self.free_map.split_at_mut(start);
        let (word, bits) = (start..)
            .zip(after)
            .chain((0..).zip(before))
            .find(|(_, bits)| **bits != 0)?;
        let bit = bits.trailing_zeros();
        *bits &= !(1 << bit);
        self.free = self.free.saturating_sub(1);
        self.next_word = word;
        Some(Frame(address_of(word, bit)))
    }

    /// Takes `count` free frames in a row: fewer than 64, aligned so that they
    /// cross no multiple of their size rounded up to a power of two, or a
    /// multiple of 64, aligned to 64 frames.
    pub fn allocate_contiguous(&mut self, count: u32) -> Option<u64> {
        if count >= u64::BITS && count.is_multiple_of(u64::BITS) {
            let words = (count / u64::BITS) as usize;
            let first = self
                .free_map
                .windows(words)
                .position(|run| run.iter().all(|&bits| bits == u64::MAX))?;
            self.free_map
                .iter_mut()
                .skip(first)
                .take(words)
                .for_each(|bits| *bits = 0);
            self.free = self.free.saturating_sub(count as usize);
            return Some(address_of(first, 0));
        }
        if !(1..u64::BITS).contains(&count) {
            return None;
        }
        let mask = (1_u64 << count).saturating_sub(1);
        let align = count.next_power_of_two();
        let (word, bits, bit) = self
            .free_map
            .iter_mut()
            .enumerate()
            .find_map(|(word, bits)| {
                let bit = (0..=u64::BITS.saturating_sub(count))
                    .step_by(align as usize)
                    .find(|&bit| *bits >> bit & mask == mask)?;
                Some((word, bits, bit))
            })?;
        *bits &= !(mask << bit);
        self.free = self.free.saturating_sub(count as usize);
        Some(address_of(word, bit))
    }

    /// Takes `LARGE_FRAMES` free frames aligned to their own size, so they can back one large page.
    pub fn allocate_large(&mut self) -> Option<u64> {
        let (runs, _) = self.free_map.as_chunks_mut::<LARGE_WORDS>();
        let (chunk, run) = runs
            .iter_mut()
            .enumerate()
            .find(|(_, run)| run.iter().all(|&bits| bits == u64::MAX))?;
        run.fill(0);
        self.free = self.free.saturating_sub(LARGE_FRAMES);
        Some(address_of(chunk.saturating_mul(LARGE_WORDS), 0))
    }

    #[expect(clippy::needless_pass_by_value, reason = "freeing consumes the frame")]
    pub fn free(&mut self, frame: Frame) {
        self.release(frame.0);
    }

    pub fn free_address(&mut self, address: u64) {
        self.release(address);
    }

    /// Moves the free frames of `range` to `other`.
    pub(crate) fn give(&mut self, other: &mut Self, range: &Range<u64>) {
        let frames = self.free_map.len().saturating_mul(u64::BITS as usize);
        for frame in (range.start..range.end).step_by(FRAME_SIZE).take(frames) {
            if self.take(frame) {
                other.release(frame);
            }
        }
    }

    /// Takes the frame at `address` if it is free.
    fn take(&mut self, address: u64) -> bool {
        let (word, mask) = position(address);
        let Some(bits) = self
            .free_map
            .get_mut(word)
            .filter(|bits| **bits & mask != 0)
        else {
            return false;
        };
        *bits &= !mask;
        self.free = self.free.saturating_sub(1);
        true
    }

    /// Copies the free map, a bit for each free frame, to `map`.
    pub(crate) fn copy_map(&self, map: &mut [u64]) {
        map.iter_mut()
            .zip(&*self.free_map)
            .for_each(|(copy, &bits)| *copy = bits);
    }

    /// Whether `map` has the bit of the frame at `address`.
    pub(crate) fn is_set(map: &[u64], address: u64) -> bool {
        let (word, mask) = position(address);
        map.get(word).is_some_and(|bits| bits & mask != 0)
    }

    fn release_range(&mut self, range: &Range<u64>) {
        let (mut frame, last) = (range.start / PAGE_SIZE, range.end / PAGE_SIZE);
        while frame < last {
            let bit = frame % BITS;
            let count = BITS.saturating_sub(bit).min(last.saturating_sub(frame));
            let mask = (u64::MAX >> BITS.saturating_sub(count)) << bit;
            if let Some(bits) = self.free_map.get_mut(word_of(frame)) {
                self.free = self
                    .free
                    .saturating_add((mask & !*bits).count_ones() as usize);
                *bits |= mask;
            }
            frame = frame.saturating_add(count);
        }
    }

    fn release(&mut self, address: u64) {
        let (word, mask) = position(address);
        if let Some(bits) = self
            .free_map
            .get_mut(word)
            .filter(|bits| **bits & mask == 0)
        {
            *bits |= mask;
            self.free = self.free.saturating_add(1);
        }
    }
}

/// The address of the frame at `bit` of free map word `word`. Both come from
/// a map sized for the physical memory, so the address cannot saturate.
fn address_of(word: usize, bit: u32) -> u64 {
    (word as u64)
        .saturating_mul(BITS)
        .saturating_add(u64::from(bit))
        .saturating_mul(PAGE_SIZE)
}

fn position(address: u64) -> (usize, u64) {
    let frame = address / PAGE_SIZE;
    (word_of(frame), 1 << (frame % BITS))
}

fn word_of(frame: u64) -> usize {
    usize::try_from(frame / BITS).unwrap_or(usize::MAX)
}

pub(crate) fn words_for(regions: &[MemoryRegion]) -> u64 {
    let end = usable(regions).map(|range| range.end).max().unwrap_or(0);
    (end / PAGE_SIZE).div_ceil(BITS)
}

/// The whole pages of each usable region, from 1 MiB: the loader already
/// rounds them, and a part page never holds the free map or a frame.
pub(crate) fn usable(regions: &[MemoryRegion]) -> impl Iterator<Item = Range<u64>> + '_ {
    regions
        .iter()
        .filter(|region| region.kind == MemoryKind::Usable)
        .map(|region| (region.start.max(LOW_MEMORY), region.end()))
        .map(|(start, end)| {
            start.checked_next_multiple_of(PAGE_SIZE).unwrap_or(end)..end & !(PAGE_SIZE - 1)
        })
        .filter(|range| range.start < range.end)
}

#[cfg(kani)]
mod proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(17)]
    fn large_runs_are_aligned_free_and_taken_whole() {
        let mut map: [u64; 2 * LARGE_WORDS] = kani::any();
        let before = map;
        let free = map.iter().map(|bits| bits.count_ones() as usize).sum();
        let mut allocator = FrameAllocator {
            free_map: &mut map,
            free,
            next_word: 0,
        };
        match allocator.allocate_large() {
            Some(address) => {
                assert_eq!(address % (LARGE_FRAMES as u64 * PAGE_SIZE), 0);
                let first = (address / PAGE_SIZE / BITS) as usize;
                let run = first..first + LARGE_WORDS;
                assert!(before[run.clone()].iter().all(|&bits| bits == u64::MAX));
                assert_eq!(allocator.free, free - LARGE_FRAMES);
                for (word, &bits) in allocator.free_map.iter().enumerate() {
                    assert_eq!(bits, if run.contains(&word) { 0 } else { before[word] });
                }
            }
            None => assert!(
                before
                    .as_chunks::<LARGE_WORDS>()
                    .0
                    .iter()
                    .all(|run| run.iter().any(|&bits| bits != u64::MAX))
            ),
        }
    }
}

/// Overwrites the `WORDS` words of stack below its caller, where the
/// functions the caller called before left what they worked with.
#[inline(never)]
pub fn wipe_stack<const WORDS: usize>() {
    let mut below = [0_u64; WORDS];
    zeroize::Zeroize::zeroize(&mut below);
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::vec;
    use std::vec::Vec;

    use super::*;

    const MIB: u64 = 1 << 20;

    const fn region(start: u64, bytes: u64, kind: MemoryKind) -> MemoryRegion {
        MemoryRegion {
            start,
            pages: bytes / PAGE_SIZE,
            kind,
        }
    }

    fn machine() -> [MemoryRegion; 4] {
        [
            region(0, 640 * 1024, MemoryKind::Usable),
            region(MIB, MIB, MemoryKind::Usable),
            region(2 * MIB, MIB, MemoryKind::Kernel),
            region(3 * MIB, 5 * MIB, MemoryKind::Usable),
        ]
    }

    fn with_allocator(
        regions: &[MemoryRegion],
        check: impl FnOnce(&mut FrameAllocator<'_>, &Range<u64>),
    ) {
        let storage = FrameAllocator::storage(regions).unwrap();
        let mut words = vec![u64::MAX; FrameAllocator::words(regions)];
        let mut allocator = FrameAllocator::new(regions, &mut words, &storage);
        check(&mut allocator, &storage);
    }

    #[test]
    fn storage_lives_in_usable_memory_above_one_mebibyte() {
        assert_eq!(
            FrameAllocator::storage(&machine()),
            Some(MIB..MIB + PAGE_SIZE)
        );
        assert_eq!(FrameAllocator::words(&machine()), 32);
    }

    #[test]
    fn only_whole_pages_of_an_unaligned_region_are_used() {
        let regions = [MemoryRegion {
            start: MIB + 0x800,
            pages: 16,
            kind: MemoryKind::Usable,
        }];
        let (first, end) = (MIB + PAGE_SIZE, MIB + 16 * PAGE_SIZE);
        with_allocator(&regions, |allocator, storage| {
            assert_eq!(storage.start, first);
            let frames: Vec<u64> = core::iter::from_fn(|| allocator.allocate())
                .map(|frame| frame.address())
                .collect();
            assert_eq!(frames.len() as u64, (end - storage.end) / PAGE_SIZE);
            assert!(
                frames
                    .iter()
                    .all(|&frame| storage.end <= frame && frame < end)
            );
        });
    }

    #[test]
    fn an_unaligned_end_keeps_only_its_whole_pages() {
        let regions = [MemoryRegion {
            start: MIB + 0x800,
            pages: 3,
            kind: MemoryKind::Usable,
        }];
        with_allocator(&regions, |allocator, storage| {
            assert_eq!(*storage, MIB + PAGE_SIZE..MIB + 2 * PAGE_SIZE);
            assert_eq!(allocator.free_frames(), 1);
            assert_eq!(allocator.allocate().unwrap().address(), MIB + 2 * PAGE_SIZE);
        });
    }

    #[test]
    fn memory_only_below_one_mebibyte_needs_no_free_map() {
        assert_eq!(
            FrameAllocator::words(&[region(0, MIB, MemoryKind::Usable)]),
            0
        );
    }

    #[test]
    fn a_small_run_crosses_no_multiple_of_its_size_rounded_up() {
        let regions = [region(MIB, MIB, MemoryKind::Usable)];
        let mut words = vec![0; FrameAllocator::words(&regions)];
        let mut allocator = FrameAllocator::new(&regions, &mut words, &(0..0));
        while allocator.allocate().is_some() {}
        for (count, align) in [(1_u32, 1), (2, 2), (3, 4), (16, 16), (17, 32), (63, 64)] {
            for bit in 0..=64 - count {
                let start = MIB + u64::from(bit) * PAGE_SIZE;
                allocator.release_range(&(start..start + u64::from(count) * PAGE_SIZE));
                let expected = bit.is_multiple_of(align).then_some(start);
                let run = allocator.allocate_contiguous(count);
                assert_eq!(run, expected, "{count} frames free from {bit}");
                while allocator.allocate().is_some() {}
            }
        }
    }

    #[test]
    fn storage_in_the_middle_of_a_region_splits_it() {
        let regions = [region(MIB, 64 * MIB, MemoryKind::Usable)];
        let storage = 5 * MIB..5 * MIB + 3 * PAGE_SIZE;
        let mut words = vec![0; FrameAllocator::words(&regions)];
        let mut allocator = FrameAllocator::new(&regions, &mut words, &storage);
        assert_eq!(allocator.free_frames() as u64, 64 * MIB / PAGE_SIZE - 3);
        let frames: Vec<u64> = core::iter::from_fn(|| allocator.allocate())
            .map(|frame| frame.address())
            .collect();
        assert!(frames.iter().all(|address| !storage.contains(address)));
    }

    #[test]
    fn contiguous_runs_are_free_aligned_and_taken_whole() {
        with_allocator(&machine(), |allocator, _| {
            let free = allocator.free_frames();
            let first = allocator.allocate_contiguous(16).unwrap();
            assert_eq!(allocator.free_frames(), free - 16);
            let single = core::iter::from_fn(|| allocator.allocate())
                .map(|frame| frame.address())
                .collect::<Vec<_>>();
            assert!(
                single
                    .iter()
                    .all(|address| !(first..first + 16 * PAGE_SIZE).contains(address))
            );
            for address in single {
                allocator.free_address(address);
            }
            assert_eq!(allocator.allocate_contiguous(0), None);
            assert_eq!(allocator.allocate_contiguous(65), None);
            let free = allocator.free_frames();
            let run = allocator.allocate_contiguous(512).unwrap();
            assert_eq!(run % (64 * PAGE_SIZE), 0);
            assert_eq!(allocator.free_frames(), free - 512);
            assert!(
                core::iter::from_fn(|| allocator.allocate())
                    .all(|frame| !(run..run + 512 * PAGE_SIZE).contains(&frame.address()))
            );
            assert_eq!(allocator.allocate_contiguous(64), None);
        });
    }

    #[test]
    fn small_runs_for_two_owners_never_share_a_frame() {
        with_allocator(&machine(), |allocator, storage| {
            let kernel = 2 * MIB..3 * MIB;
            let mut taken = vec![storage.clone(), kernel];
            for pages in [1_u32, 1, 3, 2, 1, 63] {
                let start = allocator.allocate_contiguous(pages).unwrap();
                let run = start..start + u64::from(pages) * PAGE_SIZE;
                assert!(
                    taken
                        .iter()
                        .all(|other| run.end <= other.start || other.end <= run.start)
                );
                taken.push(run);
            }
            let first = taken.pop().unwrap();
            allocator.free_address(first.start);
            let again = allocator.allocate_contiguous(1).unwrap();
            assert!(taken.iter().all(|other| !other.contains(&again)));
        });
    }

    #[test]
    fn large_runs_are_aligned_to_their_size_and_taken_whole() {
        let large = (LARGE_FRAMES as u64) * PAGE_SIZE;
        with_allocator(&machine(), |allocator, _| {
            let free = allocator.free_frames();
            let mut runs = Vec::new();
            while let Some(run) = allocator.allocate_large() {
                assert_eq!(run % large, 0);
                assert!(runs.iter().all(|&other| other != run));
                runs.push(run);
                assert_eq!(allocator.free_frames(), free - runs.len() * LARGE_FRAMES);
            }
            assert!(!runs.is_empty());
            let single = core::iter::from_fn(|| allocator.allocate())
                .map(|frame| frame.address())
                .collect::<Vec<_>>();
            assert!(single.iter().all(|address| {
                runs.iter()
                    .all(|run| !(*run..run + large).contains(address))
            }));
            let first = runs[0];
            for page in (0..LARGE_FRAMES as u64).filter(|&page| page != 1) {
                allocator.free_address(first + page * PAGE_SIZE);
            }
            assert_eq!(allocator.allocate_large(), None);
            allocator.free_address(first + PAGE_SIZE);
            assert_eq!(allocator.allocate_large(), Some(first));
            allocator.free_address(first);
            assert_eq!(allocator.allocate_large(), None);
        });
    }

    #[test]
    fn only_usable_frames_outside_low_memory_and_storage_are_free() {
        with_allocator(&machine(), |allocator, _| {
            let frames = (MIB + 5 * MIB) / PAGE_SIZE - 1;
            assert_eq!(allocator.free_frames() as u64, frames);
        });
    }

    #[test]
    fn allocated_frames_are_unique_usable_and_exhaust_memory() {
        let regions = machine();
        with_allocator(&regions, |allocator, storage| {
            let total = allocator.free_frames();
            let mut frames: Vec<u64> = core::iter::from_fn(|| allocator.allocate())
                .map(|frame| frame.address())
                .collect();
            assert_eq!(frames.len(), total);
            assert_eq!(allocator.free_frames(), 0);
            assert!(frames.iter().all(|address| {
                address % PAGE_SIZE == 0
                    && !storage.contains(address)
                    && regions.iter().any(|region| {
                        region.kind == MemoryKind::Usable
                            && (region.start..region.end()).contains(address)
                    })
                    && *address >= MIB
            }));
            frames.sort_unstable();
            frames.dedup();
            assert_eq!(frames.len(), total);
        });
    }

    #[test]
    fn freed_frames_are_reused_and_double_frees_are_ignored() {
        with_allocator(&machine(), |allocator, _| {
            let total = allocator.free_frames();
            let frame = allocator.allocate().unwrap();
            let address = frame.address();
            allocator.free(frame);
            allocator.free(Frame(address));
            assert_eq!(allocator.free_frames(), total);
            while let Some(frame) = allocator.allocate() {
                if frame.address() == address {
                    return;
                }
            }
            panic!("freed frame was never handed out again");
        });
    }

    #[test]
    fn summary_counts_usable_memory_above_4_gib_and_reclaimable_memory_separately() {
        let memory = [
            region(0, 16 * PAGE_SIZE, MemoryKind::Usable),
            region(0x10_000, 4 * PAGE_SIZE, MemoryKind::Kernel),
            region(0x14_000, 2 * PAGE_SIZE, MemoryKind::Bootloader),
            region(0x16_000, PAGE_SIZE, MemoryKind::AcpiReclaimable),
            region(0x17_000, 8 * PAGE_SIZE, MemoryKind::Reserved),
            region(0x1f_000, 32 * PAGE_SIZE, MemoryKind::Usable),
            region(FOUR_GIB - PAGE_SIZE, 3 * PAGE_SIZE, MemoryKind::Usable),
            region(FOUR_GIB + 0x10_000, PAGE_SIZE, MemoryKind::Reserved),
        ];
        assert_eq!(
            MemorySummary::of(&memory),
            MemorySummary {
                usable: 51 * 4096,
                above_4g: 2 * 4096,
                reclaimable: 3 * 4096,
                regions: 8
            }
        );
    }
}
