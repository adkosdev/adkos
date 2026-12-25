//! The kernel half of [`Paging`], on `x86_64`'s four-level page tables.
//!
//! Attack: none, passes the kernel's own mappings to the page table code

use super::Arch;
use crate::arch::Paging;

impl Paging for Arch {
    fn map_page(
        virtual_address: u64,
        tables: impl FnMut() -> Option<u64>,
        allocate: impl FnOnce() -> Option<u64>,
    ) -> bool {
        super::map_page(virtual_address, tables, allocate)
    }

    fn map_registers(
        virtual_address: u64,
        physical: u64,
        tables: impl FnMut() -> Option<u64>,
    ) -> bool {
        super::map_registers(virtual_address, physical, tables)
    }

    fn map_framebuffer(
        virtual_address: u64,
        physical: u64,
        tables: impl FnMut() -> Option<u64>,
    ) -> bool {
        super::map_framebuffer(virtual_address, physical, tables)
    }

    #[cfg(kasan)]
    fn map_read_only(
        virtual_address: u64,
        physical: u64,
        tables: impl FnMut() -> Option<u64>,
    ) -> bool {
        super::map_read_only(virtual_address, physical, tables)
    }

    /// Clears the entry and drops this CPU's translation with `invlpg`;
    /// kernel pages are not global and the kernel uses no PCID, so another
    /// CPU drops it when it next writes CR3.
    fn unmap_page(virtual_address: u64) -> bool {
        super::unmap_page(virtual_address)
    }

    /// Also builds the page table isolation template when the CPU needs it.
    fn share_kernel_half(tables: impl FnMut() -> Option<u64>) -> bool {
        super::share_kernel_half(tables)
    }

    /// Checks CR0.WP and the last-level entry of each mapping, which is
    /// enough since write permission is the AND of every level.
    fn is_read_only(start: u64, end: u64) -> bool {
        super::read_only(start, end)
    }
}
