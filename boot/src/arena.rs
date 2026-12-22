//! The loader's heap, for the IOMMU drivers' bookkeeping: a fixed arena handed out once and never
//! taken back, so it needs no firmware and keeps working after `ExitBootServices`.
//!
//! Attack: none, a bump allocator over memory the loader owns

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicUsize, Ordering};

const SIZE: usize = 64 * 1024;

#[repr(align(4096))]
struct Arena {
    bytes: UnsafeCell<[u8; SIZE]>,
    used: AtomicUsize,
}

// SAFETY: `used` hands out each byte once, so no two allocations overlap.
unsafe impl Sync for Arena {}

#[global_allocator]
static ARENA: Arena = Arena {
    bytes: UnsafeCell::new([0; SIZE]),
    used: AtomicUsize::new(0),
};

// SAFETY: every block returned lies inside the arena, is aligned as asked and is never returned twice.
unsafe impl GlobalAlloc for Arena {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let base = self.bytes.get().cast::<u8>();
        let mut found = core::ptr::null_mut();
        #[expect(
            clippy::let_underscore_must_use,
            reason = "on failure `found` stays null, which is how `alloc` says no"
        )]
        let _ = self
            .used
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                found = core::ptr::null_mut();
                let start = (base.addr().checked_add(used)?)
                    .checked_next_multiple_of(layout.align())?
                    .checked_sub(base.addr())?;
                let end = start
                    .checked_add(layout.size())
                    .filter(|end| *end <= SIZE)?;
                found = base.wrapping_add(start);
                Some(end)
            });
        found
    }

    unsafe fn dealloc(&self, _: *mut u8, _: Layout) {}
}
