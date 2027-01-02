//! Attack: none, the kernel's own allocator, fed only by kernel code

use core::alloc::{GlobalAlloc, Layout};
use core::ptr::{null_mut, with_exposed_provenance_mut};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::arch::layout::{HEAP_END, HEAP_START};
use crate::arch::{self, Arch, Cpu, MAX_CPUS, Paging};
use crate::sync::SpinLock;

/// How far the heap start may slide: half the heap range.
const SLIDE_ROOM: u64 = (HEAP_END - HEAP_START) / 2;
const PAGE: usize = 4096;
const SMALLEST: usize = 16;
const CLASSES: usize = 40;
#[cfg(kasan)]
use crate::kasan::REDZONE;
#[cfg(not(kasan))]
const REDZONE: usize = 0;

pub struct Heap {
    free: [usize; CLASSES],
    next: u64,
    mapped: usize,
}

pub static HEAP: SpinLock<Heap> = SpinLock::new(Heap {
    free: [0; CLASSES],
    next: HEAP_START,
    mapped: 0,
});

/// Whether the heap counts its allocations on each CPU, which a `selftest`
/// boot turns on for its report.
pub static COUNTING: AtomicBool = AtomicBool::new(false);
static ALLOCATIONS: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];

/// How many allocations the heap made on `cpu` while [`COUNTING`] was on.
pub fn allocations(cpu: usize) -> u64 {
    ALLOCATIONS
        .get(cpu)
        .map_or(0, |count| count.load(Ordering::Relaxed))
}

fn count_allocation() {
    if COUNTING.load(Ordering::Relaxed)
        && let Some(count) = ALLOCATIONS.get(Arch::cpu())
    {
        count.fetch_add(1, Ordering::Relaxed);
    }
}

pub struct KernelHeap;

// SAFETY: blocks are only handed out once, each is at least as large and aligned as its layout, and the lists are guarded by a lock.
unsafe impl GlobalAlloc for KernelHeap {
    #[cfg_attr(kasan, sanitize(address = "off"))]
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let Some((class, size)) = class(layout) else {
            return null_mut();
        };
        count_allocation();
        let mut heap = HEAP.lock();
        if *heap.first_free(class) == 0 && !heap.refill(class, size) {
            return null_mut();
        }
        let block = *heap.first_free(class);
        // SAFETY: the block came from a free list, so it is mapped, unused and holds the next free block.
        *heap.first_free(class) = unsafe { *with_exposed_provenance_mut::<usize>(block) };
        #[cfg(kasan)]
        crate::kasan::allocated(block as u64, layout.size() as u64, size as u64);
        with_exposed_provenance_mut(block)
    }

    #[cfg_attr(kasan, sanitize(address = "off"))]
    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        if let Some((class, size)) = class(layout) {
            let mut heap = HEAP.lock();
            heap.push(class, pointer.expose_provenance());
            #[cfg(kasan)]
            crate::kasan::poison(pointer.addr() as u64, size as u64, crate::kasan::HEAP_FREED);
            #[cfg(not(kasan))]
            let _ = size;
        }
    }
}

pub fn place(random: Option<u64>) {
    let mut heap = HEAP.lock();
    debug_assert_eq!(heap.mapped, 0);
    heap.next = HEAP_START.saturating_add(adkos_bootinfo::slide(random, SLIDE_ROOM, arch::LARGE));
}

impl Heap {
    pub const fn mapped(&self) -> usize {
        self.mapped
    }

    /// The head of the free list of `class`, 0 when it is empty.
    #[expect(
        clippy::indexing_slicing,
        reason = "`class` gives classes below `CLASSES`"
    )]
    fn first_free(&mut self, class: usize) -> &mut usize {
        &mut self.free[class]
    }

    #[cfg_attr(kasan, sanitize(address = "off"))]
    fn refill(&mut self, class: usize, size: usize) -> bool {
        let span = size.max(PAGE);
        let Some(start) = self.next.checked_next_multiple_of(span as u64) else {
            return false;
        };
        let Some(end) = start
            .checked_add(span as u64)
            .filter(|&end| end <= HEAP_END)
        else {
            return false;
        };
        let pages = span / PAGE;
        let tables = pages.div_ceil(512).saturating_add(3);
        if !crate::room_for(pages as u64, tables as u64) {
            return false;
        }
        #[cfg(kasan)]
        if !crate::kasan::heap_mapped(start, end) {
            return false;
        }
        if !(start..end).step_by(PAGE).all(|page| {
            Arch::map_page(
                page,
                crate::allocate_kernel_table,
                crate::allocate_kernel_frame,
            )
        }) {
            return false;
        }
        self.next = end;
        self.mapped = self.mapped.saturating_add(span);
        for block in (start as usize..end as usize).step_by(size).rev() {
            self.push(class, block);
        }
        true
    }

    #[cfg_attr(kasan, sanitize(address = "off"))]
    fn push(&mut self, class: usize, block: usize) {
        // SAFETY: the block is mapped, at least 16 bytes long and owned by the heap.
        unsafe { *with_exposed_provenance_mut::<usize>(block) = *self.first_free(class) };
        *self.first_free(class) = block;
    }
}

fn class(layout: Layout) -> Option<(usize, usize)> {
    let size = layout
        .size()
        .checked_add(REDZONE)?
        .max(layout.align())
        .max(SMALLEST)
        .checked_next_power_of_two()?;
    let class = size
        .trailing_zeros()
        .saturating_sub(SMALLEST.trailing_zeros()) as usize;
    (class < CLASSES).then_some((class, size))
}
