extern crate std;

use core::alloc::Layout;
use core::ptr::NonNull;
use std::alloc::{alloc_zeroed, dealloc};
use std::vec::Vec;

use super::{
    ARENA_LEAST_PAGES, ARENA_MOST_PAGES, CHUNK_PAGES, Heap, PAGE, RETURN_PAGES, Run, Source,
};

#[derive(Debug)]
struct Pages {
    given: Vec<(NonNull<u8>, usize)>,
    returned: Vec<(NonNull<u8>, usize)>,
    limit: usize,
    refused: usize,
    refuse: bool,
}

// SAFETY: each run is a fresh, page-aligned allocation of its own.
unsafe impl Source for Pages {
    fn pages(&mut self, count: usize) -> Option<NonNull<u8>> {
        let used: usize = self.given.iter().map(|&(_, pages)| pages).sum();
        if used.checked_add(count)? > self.limit {
            self.refused = self.refused.saturating_add(1);
            return None;
        }
        let layout = Layout::from_size_align(count.checked_mul(PAGE)?, PAGE).ok()?;
        // SAFETY: the layout is non-zero and freed in `drop`.
        let block = NonNull::new(unsafe { alloc_zeroed(layout) })?;
        self.given.push((block, count));
        Some(block)
    }

    fn release(&mut self, block: NonNull<u8>, count: usize) -> bool {
        let found = self.given.iter().position(|&given| given == (block, count));
        let Some(index) = found.filter(|_| !self.refuse) else {
            return false;
        };
        self.returned.push(self.given.remove(index));
        true
    }
}

impl Drop for Pages {
    fn drop(&mut self) {
        for &(block, pages) in self.given.iter().chain(&self.returned) {
            // SAFETY: each block was allocated in `pages` with this layout.
            unsafe {
                dealloc(
                    block.as_ptr(),
                    Layout::from_size_align(pages.checked_mul(PAGE).unwrap(), PAGE).unwrap(),
                );
            };
        }
    }
}

fn heap(limit: usize) -> Heap<Pages> {
    Heap::new(Pages {
        given: Vec::new(),
        returned: Vec::new(),
        limit,
        refused: 0,
        refuse: false,
    })
}

#[test]
fn small_blocks_are_aligned_distinct_and_reused() {
    let mut heap = heap(128);
    let layouts = [(1, 1), (24, 8), (100, 4), (8, 64), (2048, 2048)]
        .map(|(size, align)| Layout::from_size_align(size, align).unwrap());
    let blocks: Vec<_> = layouts
        .iter()
        .map(|&layout| heap.allocate(layout))
        .collect();
    for (&block, layout) in blocks.iter().zip(&layouts) {
        assert!(!block.is_null() && block.addr().is_multiple_of(layout.align()));
        // SAFETY: the block holds at least `layout.size()` bytes.
        unsafe { block.write_bytes(0xaa, layout.size()) };
    }
    let mut sorted = blocks.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(sorted.len(), blocks.len());
    // SAFETY: the block came from this heap with this layout.
    unsafe { heap.release(blocks[1], layouts[1]) };
    assert_eq!(heap.allocate(layouts[1]), blocks[1]);
    let arenas = heap.source.given.len();
    for _ in 0..CHUNK_PAGES * PAGE / 32 {
        assert!(!heap.allocate(layouts[1]).is_null());
    }
    assert_eq!(heap.source.given.len(), arenas);
}

#[test]
fn large_runs_split_and_come_back() {
    let mut heap = heap(8);
    let big = Layout::from_size_align(5 * PAGE, 8).unwrap();
    let first = heap.allocate(big);
    assert!(!first.is_null() && first.addr().is_multiple_of(PAGE));
    assert!(heap.allocate(big).is_null());
    // SAFETY: the block came from this heap with this layout.
    unsafe { heap.release(first, big) };
    let small_run = Layout::from_size_align(3 * PAGE, PAGE).unwrap();
    let front = heap.allocate(small_run);
    let tail = heap.allocate(Layout::from_size_align(2 * PAGE, 8).unwrap());
    assert_eq!((front, tail.addr()), (first, first.addr() + 3 * PAGE));
    assert!(
        heap.allocate(Layout::from_size_align(PAGE, 2 * PAGE).unwrap())
            .is_null()
    );
    assert!(
        heap.allocate(Layout::from_size_align(16, 8).unwrap())
            .is_null()
    );
}

#[test]
fn large_blocks_go_back_to_the_source_when_it_takes_them() {
    let mut heap = heap(4 * RETURN_PAGES);
    let large = Layout::from_size_align(RETURN_PAGES * PAGE, 8).unwrap();
    let first = heap.allocate(large);
    // SAFETY: the block came from this heap with this layout.
    unsafe { heap.release(first, large) };
    assert!(heap.source.given.is_empty() && heap.runs.is_null());
    let double = Layout::from_size_align(2 * RETURN_PAGES * PAGE, 8).unwrap();
    let whole = heap.allocate(double);
    heap.source.refuse = true;
    // SAFETY: the block came from this heap with this layout.
    unsafe { heap.release(whole, double) };
    heap.source.refuse = false;
    let front = heap.allocate(large);
    assert_eq!(front, whole);
    // SAFETY: the block came from this heap with this layout.
    unsafe { heap.release(front, large) };
    assert_eq!(heap.source.given.len(), 1);
    let smaller = Layout::from_size_align((RETURN_PAGES - 1) * PAGE, 8).unwrap();
    assert_eq!(heap.allocate(smaller), front);
}

/// Hands back a block taken from `heap` with `layout`.
fn give(heap: &mut Heap<Pages>, block: *mut u8, layout: Layout) {
    // SAFETY: the tests below hand back each block once, with the layout they took it with.
    unsafe { heap.release(block, layout) };
}

#[test]
fn runs_freed_in_pieces_serve_larger_blocks_forever() {
    let mut heap = heap(64);
    let layout = |pages: usize| Layout::from_size_align(pages * PAGE, 8).unwrap();
    let round = |heap: &mut Heap<Pages>| {
        for pages in [2, 1, 3, 2, 1] {
            let block = heap.allocate(layout(pages));
            assert!(!block.is_null());
            give(heap, block, layout(pages));
        }
        let held: Vec<_> = [1, 2, 1]
            .map(|pages| (heap.allocate(layout(pages)), pages))
            .into();
        for &(block, pages) in held.iter().rev() {
            give(heap, block, layout(pages));
        }
    };
    round(&mut heap);
    let first = heap.source.given.clone();
    for _ in 0..1000 {
        round(&mut heap);
    }
    assert_eq!(heap.source.given, first);
}

#[test]
fn runs_freed_out_of_order_merge_into_one() {
    let mut heap = heap(8);
    let page = Layout::from_size_align(PAGE, 8).unwrap();
    let whole = Layout::from_size_align(4 * PAGE, 8).unwrap();
    let block = heap.allocate(whole);
    give(&mut heap, block, whole);
    let pieces = [0; 4].map(|_| heap.allocate(page));
    assert_eq!(pieces[0], block);
    for at in [2, 0, 3, 1] {
        give(&mut heap, pieces[at], page);
    }
    assert_eq!(heap.allocate(whole), block);
    assert_eq!(heap.source.given.len(), 1);
}

/// Checks that the free runs are in address order, apart from their
/// neighbours, and each covered by blocks the source gave: a run may span
/// two blocks the source gave next to each other, once both are free.
fn check_runs(heap: &Heap<Pages>) {
    let end = |at: usize, pages: usize| at.checked_add(pages.checked_mul(PAGE)?);
    let (mut current, mut last_end) = (NonNull::new(heap.runs), 0);
    while let Some(at) = current {
        // SAFETY: every listed run starts with its `Run`.
        let run = unsafe { at.cast::<Run>().read_unaligned() };
        let here = at.as_ptr();
        let stop = end(here.addr(), run.pages).unwrap();
        assert!(
            run.pages > 0 && here.addr() > last_end,
            "runs out of order or touching"
        );
        let mut covered = here.addr();
        while covered < stop {
            let holding = |&&(block, pages): &&(NonNull<u8>, usize)| {
                block.addr().get() <= covered && Some(covered) < end(block.addr().get(), pages)
            };
            let &(block, pages) = heap
                .source
                .given
                .iter()
                .find(holding)
                .expect("a free run reaches memory the source did not give");
            covered = end(block.addr().get(), pages).unwrap();
        }
        (current, last_end) = (NonNull::new(run.next), stop);
    }
}

#[test]
fn runs_from_neighbouring_source_blocks_merge_but_are_never_returned_as_one() {
    let arena_layout = Layout::from_size_align(2 * RETURN_PAGES * PAGE, PAGE).unwrap();
    // SAFETY: the layout is non-zero and freed at the end of the test.
    let arena = NonNull::new(unsafe { alloc_zeroed(arena_layout) }).unwrap();
    // SAFETY: the second half starts inside the arena.
    let second = unsafe { arena.add(RETURN_PAGES * PAGE) };
    let mut heap = heap(0);
    heap.source
        .given
        .extend([(arena, RETURN_PAGES), (second, RETURN_PAGES)]);
    // SAFETY: each half is a free run of whole pages the source gave this heap, listed once.
    unsafe {
        heap.keep(second, RETURN_PAGES);
        heap.keep(arena, RETURN_PAGES);
    }
    check_runs(&heap);
    let whole = Layout::from_size_align(2 * RETURN_PAGES * PAGE, 8).unwrap();
    let block = heap.allocate(whole);
    assert_eq!(block, arena.as_ptr(), "the two halves serve one block");
    give(&mut heap, block, whole);
    assert!(
        heap.source.returned.is_empty(),
        "the source never gave this span as one"
    );
    check_runs(&heap);
    assert_eq!(
        heap.allocate(whole),
        arena.as_ptr(),
        "the span is kept for reuse"
    );
    heap.source.given.clear();
    drop(heap);
    // SAFETY: the arena was allocated above with this layout and no block of it is used.
    unsafe { dealloc(arena.as_ptr(), arena_layout) };
}

/// The bytes of a live block of `size` bytes.
fn bytes<'a>(block: *mut u8, size: usize) -> &'a mut [u8] {
    // SAFETY: the test below passes only live blocks it took with at least `size` bytes.
    unsafe { core::slice::from_raw_parts_mut(block, size) }
}

#[test]
fn random_blocks_never_overlap_and_keep_their_contents() {
    let mut heap = heap(1 << 14);
    let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
    let mut random = |below: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        usize::try_from(seed % u64::try_from(below).unwrap()).unwrap()
    };
    let mut live: Vec<(*mut u8, Layout, u8)> = Vec::new();
    let (steps, most_pages) = if cfg!(miri) {
        (300, 3)
    } else {
        (10_000_usize, 20)
    };
    for step in 0..steps {
        if live.len() < 64 && (live.is_empty() || random(5) < 3) {
            let size = if random(2) == 0 {
                random(2 * PAGE) + 1
            } else {
                random(most_pages) * PAGE + random(PAGE) + 1
            };
            let layout = Layout::from_size_align(size, 1 << random(5)).unwrap();
            let block = heap.allocate(layout);
            assert!(!block.is_null() && block.addr().is_multiple_of(layout.align()));
            let apart = |&(other, other_layout, _): &(*mut u8, Layout, u8)| {
                block.addr() + size <= other.addr()
                    || other.addr() + other_layout.size() <= block.addr()
            };
            assert!(
                live.iter().all(apart),
                "step {step}: two live blocks overlap"
            );
            let mark = u8::try_from(step % 251).unwrap();
            bytes(block, size).fill(mark);
            live.push((block, layout, mark));
        } else {
            let (block, layout, mark) = live.swap_remove(random(live.len()));
            let kept = bytes(block, layout.size()).iter().all(|&byte| byte == mark);
            assert!(kept, "step {step}: block changed");
            give(&mut heap, block, layout);
        }
        check_runs(&heap);
    }
}

#[test]
fn releasing_a_failed_allocation_changes_nothing() {
    let mut heap = heap(1);
    for size in [8, PAGE, 4 * PAGE] {
        let layout = Layout::from_size_align(size, 8).unwrap();
        // SAFETY: a null block is what a failed allocation returns, which `release` ignores.
        unsafe { heap.release(core::ptr::null_mut(), layout) };
    }
    assert!(heap.runs.is_null());
    assert!(heap.free.iter().all(|head| head.is_null()));
}

#[test]
fn a_growing_heap_asks_for_wider_arenas_and_wastes_little() {
    let most = if cfg!(miri) { 200 } else { 10_000 };
    for pages in [1, 9, RETURN_PAGES - 1] {
        let mut heap = heap(usize::MAX);
        let layout = Layout::from_size_align(pages * PAGE, 8).unwrap();
        let mut used = 0;
        while used < most {
            assert!(!heap.allocate(layout).is_null());
            used += pages;
        }
        check_runs(&heap);
        let held: usize = heap.source.given.iter().map(|&(_, pages)| pages).sum();
        let first = |arenas| heap.source.given.iter().take(arenas);
        assert!(first(4).all(|&(_, pages)| pages == ARENA_LEAST_PAGES));
        let widest = heap.source.given.iter().map(|&(_, pages)| pages).max();
        if !cfg!(miri) {
            assert!(held < used + used / 2, "{pages}: {held}");
            assert_eq!(widest, Some(ARENA_MOST_PAGES));
            assert!(heap.source.given.len() < 90);
        }
    }
}

#[test]
fn blocks_large_enough_to_go_back_never_share_an_arena() {
    let mut heap = heap(usize::MAX);
    let layout = Layout::from_size_align(RETURN_PAGES * PAGE, 8).unwrap();
    let blocks: Vec<_> = (0..100).map(|_| heap.allocate(layout)).collect();
    for block in blocks {
        give(&mut heap, block, layout);
    }
    assert!(heap.source.given.is_empty() && heap.arenas == 0);
}

#[test]
fn a_source_short_of_an_arena_still_gives_what_a_block_needs() {
    let limit = 1000;
    let mut heap = heap(limit);
    let page = Layout::from_size_align(PAGE, 8).unwrap();
    let small = Layout::from_size_align(16, 8).unwrap();
    for _ in 0..limit {
        assert!(!heap.allocate(page).is_null());
    }
    assert!(heap.allocate(page).is_null() && heap.allocate(small).is_null());
    assert!(heap.source.refused <= ARENA_LEAST_PAGES + 4);
}
