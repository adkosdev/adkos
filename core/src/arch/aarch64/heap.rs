//! No heap yet on `AArch64`: every allocation fails, which stops the kernel through `alloc`'s
//! error handler (Known debt). Nothing the start path calls allocates.
//!
//! Attack: none, hands out no memory

use core::alloc::{GlobalAlloc, Layout};
use core::ptr::null_mut;

struct NoHeap;

// SAFETY: never hands out memory, so no allocation can be misused.
unsafe impl GlobalAlloc for NoHeap {
    unsafe fn alloc(&self, _: Layout) -> *mut u8 {
        null_mut()
    }

    unsafe fn dealloc(&self, _: *mut u8, _: Layout) {}
}

#[global_allocator]
static HEAP: NoHeap = NoHeap;
