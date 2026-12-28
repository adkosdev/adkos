//! [`Paging`] on `x86_64`'s four-level page tables: the kernel's own
//! mappings, and each process's through [`ProcessSpace`], both passed to
//! the page table code in this layer.
//!
//! Attack: none, delegates every call to `mod.rs` and `user.rs`, which check
//! the addresses a process names

use alloc::vec::Vec;

use super::Arch;
use super::user::{AddressSpace, Roots};
use crate::arch::{Caching, Paging, ProcessSpace};

impl Paging for Arch {
    type Space = AddressSpace;
    type Roots = Roots;

    /// Also points the entry pages at the roots under page table isolation,
    /// and fences speculation when it leaves the kernel's root.
    fn set_root(roots: Option<Roots>) {
        super::user::set_root(roots);
    }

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

impl ProcessSpace for AddressSpace {
    type Roots = Roots;

    fn new(tables: impl FnMut() -> Option<u64>, free: impl FnOnce(u64)) -> Option<Self> {
        Self::new(tables, free)
    }

    fn roots(&self) -> Roots {
        Self::roots(self)
    }

    fn top_entries(&mut self) -> Option<usize> {
        Self::top_entries(self)
    }

    fn held(&self) -> u64 {
        Self::held(self)
    }

    fn tables(&self) -> u64 {
        Self::tables(self)
    }

    fn large_pages(&self) -> u64 {
        Self::large_pages(self)
    }

    fn map(
        &mut self,
        address: u64,
        writable: bool,
        executable: bool,
        tables: impl FnMut() -> Option<u64>,
        allocate: impl FnOnce() -> Option<u64>,
    ) -> Option<&mut [u8]> {
        Self::map(self, address, writable, executable, tables, allocate).map(|page| &mut page[..])
    }

    fn protect(&mut self, address: u64) -> bool {
        Self::protect(self, address)
    }

    fn map_large(
        &mut self,
        address: u64,
        physical: u64,
        tables: impl FnMut() -> Option<u64>,
    ) -> bool {
        Self::map_large(self, address, physical, tables)
    }

    fn read(&self, address: u64, len: usize) -> Option<Vec<u8>> {
        Self::read(self, address, len)
    }

    fn read_into(&self, address: u64, buffer: &mut [u8]) -> bool {
        Self::read_into(self, address, buffer)
    }

    fn write(&self, address: u64, bytes: &[u8]) -> bool {
        Self::write(self, address, bytes)
    }

    fn is_unmapped(&self, address: u64, end: u64) -> bool {
        Self::free(self, address, end)
    }

    fn map_physical(
        &mut self,
        address: u64,
        physical: u64,
        size: u64,
        caching: Caching,
        tables: impl FnMut() -> Option<u64>,
    ) -> bool {
        Self::map_physical(self, address, physical, size, caching, tables)
    }

    fn map_owned(
        &mut self,
        address: u64,
        frames: &[u64],
        tables: impl FnMut() -> Option<u64>,
    ) -> bool {
        Self::map_owned(self, address, frames, tables)
    }

    fn map_shared(
        &mut self,
        address: u64,
        frames: &[u64],
        writable: bool,
        tables: impl FnMut() -> Option<u64>,
    ) -> bool {
        Self::map_shared(self, address, frames, writable, tables)
    }

    fn reserve_shared(&mut self, address: u64, pages: u64) -> bool {
        Self::reserve_shared(self, address, pages)
    }

    fn release_shared(&mut self, address: u64, pages: u64, free: impl FnMut(u64)) -> bool {
        Self::release_shared(self, address, pages, free)
    }

    fn unmap_heap(&mut self, address: u64, pages: u64, free: impl FnMut(u64)) -> bool {
        Self::unmap_heap(self, address, pages, free)
    }

    fn release(self, free: impl FnMut(u64)) -> (u64, u64) {
        Self::release(self, free)
    }
}
