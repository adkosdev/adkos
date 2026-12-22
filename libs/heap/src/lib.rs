//! Attack: none, an allocator fed only by the program that links it

#![no_std]

use core::alloc::Layout;
use core::ptr::{self, NonNull};

pub const PAGE: usize = 4096;
const SMALLEST: usize = 16;
const CLASSES: usize = 8;
const LARGEST: usize = SMALLEST << (CLASSES - 1);
const CHUNK_PAGES: usize = 8;
const RETURN_PAGES: usize = 16;
/// Blocks of fewer than `RETURN_PAGES` share arenas, each of one part in this
/// many of the pages those before it took, so that a growing heap makes few
/// requests, each of which costs page tables of its own.
const ARENA_SHARE: usize = 4;
/// The narrowest and the widest arena, the widest below the 512 pages of a
/// large page, whose pieces the kernel does not take back.
const ARENA_LEAST_PAGES: usize = 16;
const ARENA_MOST_PAGES: usize = 256;

/// Where the heap gets its pages and gives them back.
///
/// # Safety
///
/// `pages` returns `count` page-aligned pages that are readable, writable
/// and used by nothing else until `release` gives them back; the heap
/// writes its free lists into them.
pub unsafe trait Source {
    fn pages(&mut self, count: usize) -> Option<NonNull<u8>>;
    fn release(&mut self, block: NonNull<u8>, count: usize) -> bool;
}

#[derive(Debug)]
#[repr(C)]
struct Run {
    next: *mut u8,
    pages: usize,
}

#[derive(Debug)]
pub struct Heap<S> {
    source: S,
    free: [*mut u8; CLASSES],
    runs: *mut u8,
    /// Pages taken for arenas since the source last refused one.
    arenas: usize,
}

// SAFETY: the heap owns every block it lists and is only reached through `&mut self`.
unsafe impl<S: Send> Send for Heap<S> {}

fn class(layout: Layout) -> Option<usize> {
    let size = layout
        .size()
        .max(layout.align())
        .max(SMALLEST)
        .next_power_of_two();
    (size <= LARGEST).then(|| (size / SMALLEST).trailing_zeros() as usize)
}

impl<S: Source> Heap<S> {
    pub const fn new(source: S) -> Self {
        Self {
            source,
            free: [ptr::null_mut(); CLASSES],
            runs: ptr::null_mut(),
            arenas: 0,
        }
    }

    pub fn allocate(&mut self, layout: Layout) -> *mut u8 {
        if let Some(index) = class(layout) {
            return self.take(index);
        }
        if layout.align() > PAGE {
            return ptr::null_mut();
        }
        self.pages(layout.size().div_ceil(PAGE))
    }

    /// # Safety
    /// `block` must come from `allocate` on this heap with the same `layout`, and must not be used afterwards.
    /// A null `block`, what a failed `allocate` returns, is ignored.
    pub unsafe fn release(&mut self, block: *mut u8, layout: Layout) {
        let Some(block) = NonNull::new(block) else {
            return;
        };
        // SAFETY: the caller hands back a block of its class, which is large enough for one pointer,
        // or a page-aligned run of whole pages, which this heap now owns.
        unsafe {
            if let Some(head) = class(layout).and_then(|index| self.free.get_mut(index)) {
                block.cast::<*mut u8>().write_unaligned(*head);
                *head = block.as_ptr();
            } else if !self.give_back(block, layout) {
                self.keep(block, layout.size().div_ceil(PAGE));
            }
        }
    }

    /// Lists the free run of `pages` pages at `block`, in address order,
    /// merged with the free runs right before and after it, so that runs
    /// freed in pieces serve larger blocks again.
    ///
    /// # Safety
    /// `block` must be a run of `pages` whole pages this heap owns and no
    /// one uses, not already listed.
    unsafe fn keep(&mut self, block: NonNull<u8>, pages: usize) {
        let end = |at: *mut u8, pages: usize| at.addr().saturating_add(pages.saturating_mul(PAGE));
        // SAFETY: every listed run is a free run of whole pages owned by this heap, in address
        // order, starting with its `Run`; the caller hands over `block`, large enough for one.
        unsafe {
            let mut previous: Option<NonNull<u8>> = None;
            let mut next = NonNull::new(self.runs);
            while let Some(at) = next.filter(|at| at.addr() < block.addr()) {
                previous = Some(at);
                next = NonNull::new(at.cast::<Run>().read_unaligned().next);
            }
            let mut run = Run {
                next: next.map_or(ptr::null_mut(), NonNull::as_ptr),
                pages,
            };
            if let Some(at) = next
                && end(block.as_ptr(), pages) == at.addr().get()
            {
                let after = at.cast::<Run>().read_unaligned();
                run = Run {
                    next: after.next,
                    pages: pages.saturating_add(after.pages),
                };
            }
            if let Some(previous) = previous {
                let before = previous.cast::<Run>().read_unaligned();
                if end(previous.as_ptr(), before.pages) == block.addr().get() {
                    let merged = Run {
                        next: run.next,
                        pages: before.pages.saturating_add(run.pages),
                    };
                    previous.cast::<Run>().write_unaligned(merged);
                    return;
                }
                previous.cast::<*mut u8>().write_unaligned(block.as_ptr());
            } else {
                self.runs = block.as_ptr();
            }
            block.cast::<Run>().write_unaligned(run);
        }
    }

    fn give_back(&mut self, block: NonNull<u8>, layout: Layout) -> bool {
        let pages = layout.size().div_ceil(PAGE);
        pages >= RETURN_PAGES && self.source.release(block, pages)
    }

    #[expect(
        clippy::indexing_slicing,
        reason = "`class` returns indices below `CLASSES`"
    )]
    fn take(&mut self, index: usize) -> *mut u8 {
        if self.free[index].is_null() {
            self.free[index] = self.carve(SMALLEST << index);
        }
        let block = self.free[index];
        if !block.is_null() {
            // SAFETY: every listed block is a free block of this class that starts with the next pointer.
            self.free[index] = unsafe { block.cast::<*mut u8>().read_unaligned() };
        }
        block
    }

    fn carve(&mut self, size: usize) -> *mut u8 {
        let chunk = self.pages(CHUNK_PAGES);
        let mut head = ptr::null_mut();
        if chunk.is_null() {
            return head;
        }
        for offset in (0..CHUNK_PAGES * PAGE).step_by(size).rev() {
            // SAFETY: the chunk spans CHUNK_PAGES fresh pages owned by this heap, and every block lies inside it.
            unsafe {
                let block = chunk.add(offset);
                block.cast::<*mut u8>().write_unaligned(head);
                head = block;
            }
        }
        head
    }

    fn pages(&mut self, count: usize) -> *mut u8 {
        let (mut previous, mut current) = (ptr::null_mut::<u8>(), self.runs);
        while !current.is_null() {
            // SAFETY: every listed run is a free run of whole pages owned by this heap, starting with its `Run`.
            unsafe {
                let run = current.cast::<Run>().read_unaligned();
                if let Some(left) = run.pages.checked_sub(count) {
                    let next = if left == 0 {
                        run.next
                    } else {
                        let rest = current.add(count.saturating_mul(PAGE));
                        rest.cast::<Run>().write_unaligned(Run {
                            next: run.next,
                            pages: left,
                        });
                        rest
                    };
                    if previous.is_null() {
                        self.runs = next;
                    } else {
                        previous.cast::<*mut u8>().write_unaligned(next);
                    }
                    return current;
                }
                (previous, current) = (current, run.next);
            }
        }
        self.grow(count).map_or(ptr::null_mut(), NonNull::as_ptr)
    }

    /// `count` pages from the source. A small count comes from a new arena,
    /// whose other pages stay free, if the source has room for one.
    fn grow(&mut self, count: usize) -> Option<NonNull<u8>> {
        if count >= RETURN_PAGES {
            return self.source.pages(count);
        }
        let arena = (self.arenas / ARENA_SHARE).clamp(ARENA_LEAST_PAGES, ARENA_MOST_PAGES);
        let Some(block) = self.source.pages(arena) else {
            self.arenas = 0;
            return self.source.pages(count);
        };
        self.arenas = self.arenas.saturating_add(arena);
        // SAFETY: the source just gave `arena` fresh pages, more than `count`, and no one uses those past `count`.
        unsafe {
            self.keep(
                block.add(count.saturating_mul(PAGE)),
                arena.saturating_sub(count),
            );
        }
        Some(block)
    }
}

#[cfg(test)]
mod tests;
