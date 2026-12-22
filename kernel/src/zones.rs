//! The physical memory, split by who writes it, so that a program cannot
//! place its own DRAM rows beside the rows of the kernel's most sensitive
//! frames and flip their bits (Rowhammer).
//!
//! Every page table and IOMMU table comes from one run of frames, the table
//! zone. The frames within a guard distance of the zone, or of the memory the
//! loader leaves the kernel, only ever hold the kernel's own data (its
//! heap and thread stacks). A program gets the frames past the guards.
//!
//! Attack: `kernel/src/zones.rs::no_program_frame_is_ever_within_the_guard_of_a_table`

use core::ops::Range;
use core::{fmt, iter};

use adkos_bootinfo::{MemoryKind, MemoryRegion, PAGE_SIZE};

use crate::memory::{Frame, FrameAllocator, WORD_BYTES, usable, words_for};
use crate::process::RESERVE_PAGES;

const MIB: u64 = 1 << 20;
/// The zone starts and ends on this boundary, a word of the free map, so that
/// the long runs an IOMMU takes from it fit whole.
const ALIGN: u64 = MIB / 4;
/// The narrowest and the widest guard. A row stride, a DRAM row's bytes times
/// the banks, ranks and channels interleaved over it, is at most 2 MiB on the
/// desktop and laptop memory whose mapping has been published, so these are
/// 2 and 16 rows or more.
const GUARD_LEAST: u64 = 4 * MIB;
const GUARD_MAX: u64 = 32 * MIB;
/// The guard is one part in this many of the usable memory, from
/// [`GUARD_LEAST`] to [`GUARD_MAX`].
const GUARD_SHARE: u64 = 64;
/// The zone is one part in this many of the usable memory, from
/// [`TABLES_LEAST`] to [`TABLES_MAX`], and never less than one in
/// [`TABLES_LEAST_SHARE`]: four times what maps all of it once in 4 KiB
/// pages.
const TABLES_SHARE: u64 = 32;
const TABLES_LEAST: u64 = 5 * MIB / 2;
const TABLES_MAX: u64 = 256 * MIB;
const TABLES_LEAST_SHARE: u64 = 128;

/// How often the zone and its guards halve to fit a memory in small pieces.
const HALVINGS: u32 = 3;

/// Free maps [`Zones`] keeps, one after another in their storage.
pub const ZONE_MAPS: usize = 4;

/// What a frame is for, which decides where it may lie.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Use {
    /// Memory a program or a device can write.
    Program,
    /// Data only the kernel writes.
    Kernel,
    /// A page table or an IOMMU table.
    Table,
}

/// Free frames by what they can be used for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FreeFrames {
    pub program: u64,
    /// In the guards, which only the kernel's own data may take.
    pub guard: u64,
    pub tables: u64,
}

impl FreeFrames {
    #[must_use]
    pub const fn total(self) -> u64 {
        self.program
            .saturating_add(self.guard)
            .saturating_add(self.tables)
    }

    /// Their size, in KiB.
    #[must_use]
    pub const fn kib(self) -> u64 {
        self.total().saturating_mul(PAGE_SIZE / 1024)
    }

    /// The frames a program's charge can count on, the kernel's reserve
    /// included: the guards stand for the reserve as far as they reach.
    #[must_use]
    pub fn available(self) -> u64 {
        self.program.saturating_add(self.guard.min(RESERVE_PAGES))
    }

    /// The frames programs can take while the kernel keeps `kept` for its
    /// own data, which the guards serve first.
    #[must_use]
    pub const fn spare(self, kept: u64) -> u64 {
        self.program.saturating_sub(kept.saturating_sub(self.guard))
    }
}

/// Where the table zone lies and how wide its guards are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// The free maps, right below the tables: a flipped bit there would hand
    /// a frame out twice.
    pub maps: Range<u64>,
    pub tables: Range<u64>,
    pub guard: u64,
}

impl Plan {
    /// Places the zone at the end of the highest usable region that holds it
    /// with the free maps and both guards. If none does, it tries half the
    /// zone, down to an eighth, and only then half the guard, down to the
    /// least.
    #[must_use]
    pub fn of(regions: &[MemoryRegion]) -> Option<Self> {
        let total = usable(regions).fold(0_u64, |total, range| {
            total.saturating_add(range.end.saturating_sub(range.start))
        });
        let maps = words_for(regions)
            .checked_mul(WORD_BYTES)?
            .checked_mul(ZONE_MAPS as u64)?
            .checked_next_multiple_of(PAGE_SIZE)?;
        let guard = aligned(total / GUARD_SHARE).clamp(GUARD_LEAST, GUARD_MAX);
        let tables = aligned(total / TABLES_SHARE)
            .clamp(TABLES_LEAST, TABLES_MAX)
            .max(aligned(total / TABLES_LEAST_SHARE));
        let place = |size: u64, guard: u64| {
            usable(regions)
                .filter_map(|range| {
                    let end = aligned(range.end.checked_sub(guard)?);
                    let start = end.checked_sub(size)?;
                    let maps = start.checked_sub(maps)?..start;
                    (maps.start.checked_sub(guard)? >= range.start).then_some(Self {
                        maps,
                        tables: start..end,
                        guard,
                    })
                })
                .max_by_key(|plan| plan.tables.start)
        };
        (0..=HALVINGS).find_map(|halvings| {
            let guard = aligned(guard >> halvings).max(GUARD_LEAST);
            (0..=HALVINGS).find_map(|halvings| place(aligned(tables >> halvings), guard))
        })
    }

    /// The memory no program frame may lie in: the zone, the free maps and
    /// what the loader leaves the kernel, each with its guards.
    fn guarded<'a>(&'a self, regions: &'a [MemoryRegion]) -> impl Iterator<Item = Range<u64>> + 'a {
        regions
            .iter()
            .filter(|region| matches!(region.kind, MemoryKind::Kernel | MemoryKind::Bootloader))
            .map(|region| region.start..region.end())
            .chain(iter::once(self.maps.start..self.tables.end))
            .map(|kept| kept.start.saturating_sub(self.guard)..kept.end.saturating_add(self.guard))
    }
}

impl fmt::Display for Plan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let tables = self.tables.end.saturating_sub(self.tables.start);
        write!(
            formatter,
            "adkos: table zone={} KiB guard={} KiB",
            tables / 1024,
            self.guard / 1024
        )
    }
}

const fn aligned(bytes: u64) -> u64 {
    bytes & !(ALIGN - 1)
}

/// The frame allocators of each use, over one physical memory.
#[derive(Debug)]
pub struct Zones<'a> {
    program: FrameAllocator<'a>,
    guard: FrameAllocator<'a>,
    tables: FrameAllocator<'a>,
    /// The frames that go back to the guards, a bit each.
    guarded: &'a mut [u64],
    zone: Range<u64>,
}

impl<'a> Zones<'a> {
    /// Splits the usable memory of `regions` by `plan`. Each of `maps`, which
    /// the kernel keeps at `plan.maps`, has [`FrameAllocator::words`] words.
    #[must_use]
    pub fn new(regions: &[MemoryRegion], maps: [&'a mut [u64]; ZONE_MAPS], plan: &Plan) -> Self {
        let [program, guard, tables, guarded] = maps;
        let mut program = FrameAllocator::new(regions, program, &plan.maps);
        let mut guard = FrameAllocator::empty(guard);
        let mut tables = FrameAllocator::empty(tables);
        program.give(&mut tables, &plan.tables);
        for range in plan.guarded(regions) {
            program.give(&mut guard, &range);
        }
        guard.copy_map(guarded);
        Self {
            program,
            guard,
            tables,
            guarded,
            zone: plan.tables.clone(),
        }
    }

    #[must_use]
    pub const fn free_frames(&self) -> FreeFrames {
        FreeFrames {
            program: self.program.free_frames() as u64,
            guard: self.guard.free_frames() as u64,
            tables: self.tables.free_frames() as u64,
        }
    }

    pub fn allocate(&mut self, purpose: Use) -> Option<Frame> {
        match purpose {
            Use::Program => self.program.allocate(),
            Use::Kernel => self.guard.allocate().or_else(|| self.program.allocate()),
            Use::Table => self.tables.allocate(),
        }
    }

    /// `count` frames in a row for a program's DMA buffer, or for a table.
    pub fn allocate_contiguous(&mut self, count: u32, purpose: Use) -> Option<u64> {
        match purpose {
            Use::Program | Use::Kernel => self.program.allocate_contiguous(count),
            Use::Table => self.tables.allocate_contiguous(count),
        }
    }

    /// Frames for one large page of a program.
    pub fn allocate_large(&mut self) -> Option<u64> {
        self.program.allocate_large()
    }

    /// What the frame at `address`, once allocated, may be used for.
    #[must_use]
    pub fn purpose(&self, address: u64) -> Use {
        if self.zone.contains(&address) {
            Use::Table
        } else if FrameAllocator::is_set(self.guarded, address) {
            Use::Kernel
        } else {
            Use::Program
        }
    }

    /// Gives the frame at `address` back to the zone it came from.
    pub fn free(&mut self, address: u64) {
        let zone = match self.purpose(address) {
            Use::Table => &mut self.tables,
            Use::Kernel => &mut self.guard,
            Use::Program => &mut self.program,
        };
        zone.free_address(address);
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::vec;
    use std::vec::Vec;

    use super::*;

    const GIB: u64 = 1 << 30;

    const fn region(range: Range<u64>, kind: MemoryKind) -> MemoryRegion {
        MemoryRegion {
            start: range.start,
            pages: range.end.saturating_sub(range.start) / PAGE_SIZE,
            kind,
        }
    }

    const fn usable_region(range: Range<u64>) -> MemoryRegion {
        region(range, MemoryKind::Usable)
    }

    /// A small machine: the loader's pages lie between two usable regions.
    fn machine() -> Vec<MemoryRegion> {
        vec![
            usable_region(MIB..40 * MIB),
            region(40 * MIB..42 * MIB, MemoryKind::Kernel),
            region(42 * MIB..44 * MIB, MemoryKind::Bootloader),
            usable_region(44 * MIB..80 * MIB),
        ]
    }

    fn with_zones(regions: &[MemoryRegion], check: impl FnOnce(&mut Zones<'_>, &Plan)) {
        let plan = Plan::of(regions).unwrap();
        let words = FrameAllocator::words(regions);
        let mut maps = vec![u64::MAX; words.saturating_mul(ZONE_MAPS)];
        let mut maps = maps.chunks_mut(words);
        let maps = core::array::from_fn(|_| maps.next().unwrap());
        check(&mut Zones::new(regions, maps, &plan), &plan);
    }

    fn drain(zones: &mut Zones<'_>, purpose: Use) -> Vec<u64> {
        core::iter::from_fn(|| zones.allocate(purpose))
            .map(|frame| frame.address())
            .collect()
    }

    /// The bytes between two frames, or 0 when they touch.
    fn apart(one: u64, other: u64) -> u64 {
        one.abs_diff(other).saturating_sub(PAGE_SIZE)
    }

    #[test]
    #[cfg_attr(miri, ignore = "hands out every frame, which takes Miri minutes")]
    fn no_program_frame_is_ever_within_the_guard_of_a_table() {
        with_zones(&machine(), |zones, plan| {
            let free = zones.free_frames();
            let run = zones.allocate_contiguous(16, Use::Program).unwrap();
            let large = zones.allocate_large().unwrap();
            let mut programs = drain(zones, Use::Program);
            programs.extend((0..16).map(|page| run + page * PAGE_SIZE));
            programs.extend((0..512).map(|page| large + page * PAGE_SIZE));
            assert_eq!(programs.len() as u64, free.program);
            let tables = drain(zones, Use::Table);
            assert_eq!(tables.len() as u64, free.tables);
            assert!(tables.iter().all(|table| plan.tables.contains(table)));
            let kernel = 40 * MIB..44 * MIB;
            for &frame in &programs {
                for table in [
                    plan.maps.start,
                    plan.tables.end - PAGE_SIZE,
                    kernel.start,
                    kernel.end - PAGE_SIZE,
                ] {
                    assert!(apart(frame, table) >= plan.guard, "{frame:#x} {table:#x}");
                }
                assert!(
                    !(plan.maps.start..plan.tables.end).contains(&frame)
                        && !kernel.contains(&frame)
                );
            }
            assert_eq!(zones.allocate_contiguous(1, Use::Program), None);
            assert_eq!(zones.allocate_large(), None);
            assert_eq!(drain(zones, Use::Kernel).len() as u64, free.guard);
            assert_eq!(zones.free_frames(), FreeFrames::default());
        });
    }

    #[test]
    #[cfg_attr(miri, ignore = "hands out every frame, which takes Miri minutes")]
    fn the_guards_hold_the_kernels_data_first_and_nothing_else() {
        with_zones(&machine(), |zones, _| {
            let free = zones.free_frames();
            let first: Vec<u64> = (0..free.guard)
                .map(|_| zones.allocate(Use::Kernel).unwrap().address())
                .collect();
            assert_eq!(zones.free_frames(), FreeFrames { guard: 0, ..free });
            let past = zones.allocate(Use::Kernel).unwrap().address();
            assert_eq!(zones.free_frames().program, free.program - 1);
            let programs = drain(zones, Use::Program);
            assert!(!programs.contains(&past));
            assert!(first.iter().all(|frame| !programs.contains(frame)));
        });
    }

    #[test]
    #[cfg_attr(miri, ignore = "hands out every frame, which takes Miri minutes")]
    fn freed_frames_go_back_to_the_zone_they_came_from() {
        with_zones(&machine(), |zones, _| {
            let free = zones.free_frames();
            for purpose in [Use::Table, Use::Kernel, Use::Program] {
                let taken = drain(zones, purpose);
                for frame in taken {
                    zones.free(frame);
                    zones.free(frame);
                }
                assert_eq!(zones.free_frames(), free, "{purpose:?}");
            }
        });
    }

    #[test]
    #[cfg_attr(miri, ignore = "hands out every frame, which takes Miri minutes")]
    fn an_empty_table_zone_refuses_tables_and_takes_nothing_else() {
        with_zones(&machine(), |zones, _| {
            let tables = drain(zones, Use::Table);
            let free = zones.free_frames();
            for _ in 0..10 * tables.len() {
                assert!(zones.allocate(Use::Table).is_none());
            }
            for count in [1, 64, 512, u32::MAX] {
                assert_eq!(zones.allocate_contiguous(count, Use::Table), None);
            }
            assert_eq!(zones.free_frames(), free);
            zones.free(tables[0]);
            assert_eq!(
                zones.allocate(Use::Table).map(|frame| frame.address()),
                Some(tables[0])
            );
        });
    }

    #[test]
    fn an_iommus_device_table_fits_the_smallest_zone() {
        with_zones(&machine(), |zones, plan| {
            assert_eq!(plan.tables.end - plan.tables.start, TABLES_LEAST);
            let run = zones.allocate_contiguous(512, Use::Table).unwrap();
            assert!(plan.tables.contains(&run));
            assert!(run + 512 * PAGE_SIZE <= plan.tables.end);
        });
    }

    #[test]
    fn the_zone_and_its_guards_grow_with_the_memory() {
        let sizes = |bytes| {
            let plan = Plan::of(&[usable_region(MIB..MIB + bytes)]).unwrap();
            (plan.tables.end - plan.tables.start, plan.guard)
        };
        assert_eq!(
            (TABLES_LEAST, GUARD_LEAST, GUARD_MAX),
            (5 * MIB / 2, 4 * MIB, 32 * MIB)
        );
        assert_eq!(sizes(64 * MIB), (TABLES_LEAST, GUARD_LEAST));
        assert_eq!(sizes(512 * MIB), (16 * MIB, 8 * MIB));
        assert_eq!(sizes(4 * GIB), (128 * MIB, GUARD_MAX));
        assert_eq!(sizes(1024 * GIB), (8 * GIB, GUARD_MAX));
        for bytes in [8 * GIB, 16 * GIB, 32 * GIB] {
            assert_eq!(sizes(bytes), (TABLES_MAX, GUARD_MAX));
        }
        let absurd = (u64::MAX - MIB) & !(PAGE_SIZE - 1);
        assert_eq!(sizes(absurd), (aligned(absurd / 128), GUARD_MAX));
    }

    #[test]
    fn the_zone_lies_in_the_highest_region_that_holds_it_with_its_guards() {
        let plan = |regions: &[MemoryRegion]| Plan::of(regions);
        let low = usable_region(MIB..60 * MIB);
        let small = usable_region(70 * MIB..80 * MIB);
        assert!(plan(&[low, small]).unwrap().tables.end <= 56 * MIB);
        let high = usable_region(70 * MIB..90 * MIB);
        assert!(plan(&[low, high]).unwrap().tables.start >= 74 * MIB);
        assert_eq!(plan(&[usable_region(MIB..9 * MIB)]), None);
        assert_eq!(plan(&[usable_region(MIB..9 * MIB + PAGE_SIZE)]), None);
        let least = plan(&[usable_region(MIB..10 * MIB)]).unwrap();
        assert!(least.tables.end - least.tables.start < TABLES_LEAST);
        assert!(least.maps.start - least.guard >= MIB);
    }

    #[test]
    fn the_free_maps_lie_right_below_the_tables() {
        let plan = Plan::of(&machine()).unwrap();
        assert_eq!(plan.maps.end, plan.tables.start);
        let bytes = words_for(&machine()) * WORD_BYTES * ZONE_MAPS as u64;
        assert!(plan.maps.end - plan.maps.start >= bytes);
        assert!(plan.maps.start.is_multiple_of(PAGE_SIZE));
    }

    #[test]
    fn a_memory_in_small_pieces_still_gets_a_zone() {
        let pieces = |mib: u64| {
            let regions: Vec<_> = (0..32)
                .map(|piece| (1 + piece * 256) * MIB)
                .map(|start| usable_region(start..start + mib * MIB))
                .collect();
            Plan::of(&regions).map(|plan| (plan.tables.end - plan.tables.start, plan.guard))
        };
        assert_eq!(pieces(255), Some((255 * MIB / 2, GUARD_MAX)));
        assert_eq!(pieces(64), Some((16 * MIB, 16 * MIB)));
        assert!(pieces(11).is_some_and(|(_, guard)| guard == GUARD_LEAST));
        assert_eq!(pieces(8), None);
    }

    #[test]
    fn sizes_round_down_to_the_alignment() {
        for (bytes, whole) in [
            (0, 0),
            (ALIGN - 1, 0),
            (ALIGN, ALIGN),
            (2 * ALIGN - 1, ALIGN),
            (3 * ALIGN, 3 * ALIGN),
        ] {
            assert_eq!(aligned(bytes), whole);
        }
    }

    #[test]
    fn the_guards_stand_for_the_reserve_only_as_far_as_they_reach() {
        let free = |program, guard| FreeFrames {
            program,
            guard,
            tables: 7,
        };
        assert_eq!((free(10, 5).total(), free(10, 5).kib()), (22, 88));
        assert_eq!(free(10, 5).available(), 15);
        assert_eq!(free(10, RESERVE_PAGES + 9).available(), 10 + RESERVE_PAGES);
        assert_eq!(free(10, 5).spare(5), 10);
        assert_eq!(free(10, 5).spare(8), 7);
        assert_eq!(free(10, 5).spare(u64::MAX), 0);
    }

    #[test]
    fn the_boot_line_gives_the_sizes_in_kibibytes() {
        let plan = Plan {
            maps: 0..MIB,
            tables: MIB..3 * MIB,
            guard: 4 * MIB,
        };
        assert_eq!(
            std::format!("{plan}"),
            "adkos: table zone=2048 KiB guard=4096 KiB"
        );
    }
}
