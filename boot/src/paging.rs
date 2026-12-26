//! How the kernel may reach each page the loader maps for it, said once for every
//! architecture: each architecture's layer turns an [`Access`] into its own page-entry bits.
//!
//! The tables are four levels of 512 entries over 4 KiB pages, which every architecture the
//! loader supports walks the same way; only the bits of an entry differ.
//!
//! Attack: none, a plain value the handoff picks from the kernel's own signed image

use crate::arch;
use crate::uefi::{PAGE_SIZE, Status};

/// How the kernel may reach a page. A page is never both written and run, so no value can
/// say so.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// Only read: read-only kernel data and its alias in the physical window.
    Constant,
    /// Read and written, never run: the physical window and the kernel's writable data.
    Writable,
    /// Read and written, never run, and never cached or read ahead: the physical window where
    /// the firmware lists no memory, which holds device registers.
    Registers,
    /// Read and run, never written: the kernel's code and the trampoline that enters it.
    Executable,
}

impl Access {
    /// The access a kernel segment gets: run if it holds code, else written if it is
    /// writable and not made read only after relocation, else only read.
    pub const fn of_segment(executable: bool, writable: bool) -> Self {
        if executable {
            Self::Executable
        } else if writable {
            Self::Writable
        } else {
            Self::Constant
        }
    }

    pub const fn is_writable(self) -> bool {
        matches!(self, Self::Writable | Self::Registers)
    }
}

pub type Table = [u64; 512];

pub const LARGE_PAGE: u64 = 1 << 21;
/// The end of the lower half, the first 256 entries of the root.
pub const LOWER_HALF_END: u64 = 1 << 47;
const TABLE_SIZE: u64 = 4096;

/// The shift of the address bits that index each level, from the root down.
const SHIFTS: [u32; 4] = [39, 30, 21, 12];

const fn index(virtual_address: u64, shift: u32) -> usize {
    ((virtual_address >> shift) & 511) as usize
}

#[derive(Debug)]
pub struct AddressSpace {
    tables: &'static mut [Table],
    used: usize,
}

impl AddressSpace {
    pub fn new(tables: &'static mut [Table]) -> Self {
        Self { tables, used: 1 }
    }

    pub fn root(&self) -> u64 {
        self.tables.as_ptr().addr() as u64
    }

    pub fn map_huge(
        &mut self,
        virtual_address: u64,
        physical: u64,
        access: Access,
    ) -> Result<(), Status> {
        self.map(virtual_address, physical, access, 1)
    }

    pub fn map_large(
        &mut self,
        virtual_address: u64,
        physical: u64,
        access: Access,
    ) -> Result<(), Status> {
        self.map(virtual_address, physical, access, 2)
    }

    pub fn map_page(
        &mut self,
        virtual_address: u64,
        physical: u64,
        access: Access,
    ) -> Result<(), Status> {
        self.map(virtual_address, physical, access, 3)
    }

    fn map(
        &mut self,
        virtual_address: u64,
        physical: u64,
        access: Access,
        depth: usize,
    ) -> Result<(), Status> {
        *self.leaf(virtual_address, depth)? = arch::leaf_entry(physical, access, depth);
        Ok(())
    }

    /// Takes the pages from `virtual_address` for `size` bytes, both on whole
    /// pages, out of the address space.
    pub fn unmap(&mut self, virtual_address: u64, size: u64) -> Result<(), Status> {
        let end = virtual_address.saturating_add(size);
        let mut address = virtual_address;
        while address < end {
            let large =
                address.is_multiple_of(LARGE_PAGE) && address.saturating_add(LARGE_PAGE) <= end;
            let (depth, step) = if large {
                (2, LARGE_PAGE)
            } else {
                (3, TABLE_SIZE)
            };
            *self.leaf(address, depth)? = 0;
            address = address.saturating_add(step);
        }
        Ok(())
    }

    /// The entry that maps `virtual_address` in the table `depth` levels
    /// below the root, making the tables on the way and splitting a 2 MiB page
    /// it meets; no caller maps anything inside a 1 GiB page.
    fn leaf(&mut self, virtual_address: u64, depth: usize) -> Result<&mut u64, Status> {
        let mut levels = SHIFTS.iter().map(|&shift| index(virtual_address, shift));
        let table = levels
            .by_ref()
            .take(depth)
            .enumerate()
            .try_fold(0, |table, (level, slot)| self.child(table, slot, level))?;
        let slot = levels.next().ok_or(Status::LOAD_ERROR)?;
        self.entry(table, slot)
    }

    /// The table under entry `slot` of `table`, `level` levels below the
    /// root. A new one maps nothing, or what the 2 MiB page it takes the
    /// place of did; a 1 GiB page is never split, as its entries would point
    /// to tables.
    fn child(&mut self, table: usize, slot: usize, level: usize) -> Result<usize, Status> {
        let root = self.root();
        let entry = *self.entry(table, slot)?;
        if arch::is_table(entry) {
            return (entry & arch::ENTRY_ADDRESS)
                .checked_sub(root)
                .map(|offset| offset / TABLE_SIZE)
                .and_then(|child| usize::try_from(child).ok())
                .ok_or(Status::LOAD_ERROR);
        }
        if arch::is_present(entry) && level < 2 {
            return Err(Status::LOAD_ERROR);
        }
        let child = self.used;
        let address = self.physical(child).ok_or(Status::OUT_OF_RESOURCES)?;
        self.used = child.saturating_add(1);
        if arch::is_present(entry) {
            let pages = (arch::split_entry(entry)..).step_by(PAGE_SIZE);
            for (small, page) in self.tables.get_mut(child).into_iter().flatten().zip(pages) {
                *small = page;
            }
        }
        *self.entry(table, slot)? = arch::table_entry(address);
        Ok(child)
    }

    fn entry(&mut self, table: usize, slot: usize) -> Result<&mut u64, Status> {
        self.tables
            .get_mut(table)
            .and_then(|table| table.get_mut(slot))
            .ok_or(Status::LOAD_ERROR)
    }

    fn physical(&self, table: usize) -> Option<u64> {
        Some(self.tables.get(table)?.as_ptr().addr() as u64)
    }
}
