//! Attack: none, drives the processor or firmware state it set up itself

mod port;

use adkos_acpi::PmTimer;
use adkos_bootinfo::rate;
use adkos_bytes::le;

use adkos_elf::Machine;

use crate::paging::Access;
use crate::uefi::{PAGE_SIZE, Status};

/// The machine whose kernels this loader runs.
pub const MACHINE: Machine = Machine::X86_64;

/// Where the firmware finds the loader on x86-64: the removable-media path.
pub const LOADER_PATH: &str = "\\EFI\\BOOT\\BOOTX64.EFI";

/// The pages where OVMF, the firmware of virtual machines, looks at every
/// start for the parameters of an IGVM file (`PcdOvmfIgvmParamBase` and
/// `PcdOvmfIgvmHobBase`): its memory map and CPU count, and the programs to
/// boot. edk2-stable202511 gives both pages to the system as free memory, and
/// a reset keeps memory, so whatever the system left there would steer the
/// next boot. Later releases reserve them.
pub const FIRMWARE_PARAMETERS: [u64; 2] = [0x81_2000, 0x81_3000];

const PM_FREQUENCY: u64 = 3_579_545;
const PM_NARROW_MASK: u64 = 0x00ff_ffff;
/// Reads of a PM timer that must show it moved: far more than one tick takes.
const PM_STUCK_READS: u32 = 100_000;
/// The least span counted against the PM timer: a hundredth of a second.
const PM_LEAST_SPAN: u64 = PM_FREQUENCY / 100;
/// The longest: a tenth of a second.
const PM_MOST_SPAN: u64 = PM_FREQUENCY / 10;
/// How many times the reads a span takes may be spent on it, so a timer that stops part way
/// falls back within seconds however slow it is to read.
const PM_READS_SPARE: u64 = 100;

pub type Table = [u64; 512];

const PRESENT: u64 = 1;
const WRITABLE: u64 = 1 << 1;
const HUGE: u64 = 1 << 7;
const ADDRESS: u64 = 0x000f_ffff_ffff_f000;
const TABLE_SIZE: u64 = 4096;
pub const LARGE_PAGE: u64 = 1 << 21;

/// The bits of a page entry that let the kernel reach a page as `access` says.
const fn entry_flags(access: Access) -> u64 {
    match access {
        Access::Constant => PRESENT | NO_EXECUTE,
        Access::Writable => PRESENT | WRITABLE | NO_EXECUTE,
        Access::Executable => PRESENT,
    }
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
        *self.leaf(virtual_address, 1)? = physical | entry_flags(access) | HUGE;
        Ok(())
    }

    pub fn map_large(
        &mut self,
        virtual_address: u64,
        physical: u64,
        access: Access,
    ) -> Result<(), Status> {
        *self.leaf(virtual_address, 2)? = physical | entry_flags(access) | HUGE;
        Ok(())
    }

    pub fn map_page(
        &mut self,
        virtual_address: u64,
        physical: u64,
        access: Access,
    ) -> Result<(), Status> {
        *self.leaf(virtual_address, 3)? = physical | entry_flags(access);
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
            .try_fold(0, |table, slot| self.child(table, slot))?;
        let slot = levels.next().ok_or(Status::LOAD_ERROR)?;
        self.entry(table, slot)
    }

    /// The table under entry `slot` of `table`. A new one maps nothing, or
    /// what the 2 MiB page it takes the place of did.
    fn child(&mut self, table: usize, slot: usize) -> Result<usize, Status> {
        let root = self.root();
        let entry = *self.entry(table, slot)?;
        if entry & PRESENT != 0 && entry & HUGE == 0 {
            return (entry & ADDRESS)
                .checked_sub(root)
                .map(|offset| offset / TABLE_SIZE)
                .and_then(|child| usize::try_from(child).ok())
                .ok_or(Status::LOAD_ERROR);
        }
        let child = self.used;
        let address = self.physical(child).ok_or(Status::OUT_OF_RESOURCES)?;
        self.used = child.saturating_add(1);
        if entry & PRESENT != 0 {
            let pages = ((entry & !HUGE)..).step_by(PAGE_SIZE);
            for (small, page) in self.tables.get_mut(child).into_iter().flatten().zip(pages) {
                *small = page;
            }
        }
        *self.entry(table, slot)? = address | PRESENT | WRITABLE;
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

/// The shift of the address bits that index each level, from the root down.
const SHIFTS: [u32; 4] = [39, 30, 21, 12];

const fn index(virtual_address: u64, shift: u32) -> usize {
    ((virtual_address >> shift) & 511) as usize
}

/// A word for KASLR from `RDSEED`, `RDRAND` and the firmware's random bytes
/// hashed together, so no one source decides it, or `None` when none of them
/// delivers.
pub fn random(firmware: Option<[u8; 32]>) -> Option<u64> {
    let (seed, random) = (hardware_seed(), hardware_random());
    if seed.is_none() && random.is_none() && firmware.is_none() {
        return None;
    }
    let mut words = [0; 48];
    words[..8].copy_from_slice(&seed.unwrap_or(0).to_le_bytes());
    words[8..16].copy_from_slice(&random.unwrap_or(0).to_le_bytes());
    words[16..].copy_from_slice(&firmware.unwrap_or_default());
    let mut word = [0; 8];
    word.copy_from_slice(&adkos_sign::sha512(&words)[..8]);
    Some(le::u64(word))
}

fn hardware_seed() -> Option<u64> {
    use core::arch::x86_64::{__cpuid, __cpuid_count};
    const RDSEED: u32 = 1 << 18;
    if __cpuid(0).eax < 7 || __cpuid_count(7, 0).ebx & RDSEED == 0 {
        return None;
    }
    (0..16).find_map(|_| {
        let (value, ok): (u64, u8);
        // SAFETY: CPUID above reports RDSEED, which only writes its output registers.
        unsafe {
            core::arch::asm!("rdseed {}", "setc {}", out(reg) value, out(reg_byte) ok, options(nomem, nostack));
        }
        (ok != 0 && value != 0 && value != u64::MAX).then_some(value)
    })
}

fn hardware_random() -> Option<u64> {
    use core::arch::x86_64::__cpuid;
    const RDRAND: u32 = 1 << 30;
    if __cpuid(1).ecx & RDRAND == 0 {
        return None;
    }
    (0..16).find_map(|_| {
        let (value, ok): (u64, u8);
        // SAFETY: CPUID above reports RDRAND, which only writes its output registers.
        unsafe {
            core::arch::asm!("rdrand {}", "setc {}", out(reg) value, out(reg_byte) ok, options(nomem, nostack));
        }
        (ok != 0 && value != 0 && value != u64::MAX).then_some(value)
    })
}

/// Whether the CPU maps 1 GiB pages (CPUID `0x8000_0001`, EDX bit 26).
pub fn huge_pages() -> bool {
    use core::arch::x86_64::__cpuid;
    const EXTENDED_FEATURES: u32 = 0x8000_0001;
    const PAGE_1GB: u32 = 1 << 26;
    __cpuid(0x8000_0000).eax >= EXTENDED_FEATURES && __cpuid(EXTENDED_FEATURES).edx & PAGE_1GB != 0
}

/// The time stamp counter, which ticks at a fixed rate on the CPUs the loader supports.
pub fn counter() -> u64 {
    // SAFETY: RDTSC exists on every x86_64 CPU and has no side effects.
    unsafe { core::arch::x86_64::_rdtsc() }
}

/// The counter's ticks per second, counted against the ACPI PM timer from readings taken in
/// pairs ([`rate`]), or `None` when the timer does not move or gives no rate.
pub fn counter_hz_against_pm_timer(timer: PmTimer) -> Option<u64> {
    let mask = if timer.wide {
        u64::from(u32::MAX)
    } else {
        PM_NARROW_MASK
    };
    let mut reference = || u64::from(port::read_pm_timer(timer.port));
    let first = reference();
    (0..PM_STUCK_READS).find(|_| reference() != first)?;
    let (start, width) = rate::read_pair(counter, &mut reference, mask);
    let span = rate::span(PM_LEAST_SPAN, width, PM_MOST_SPAN);
    let expected_reads = span
        .checked_div(width)
        .unwrap_or(span)
        .saturating_add(1)
        .saturating_mul(2);
    (0..expected_reads.saturating_mul(PM_READS_SPARE))
        .find(|_| reference().wrapping_sub(start.reference) & mask >= span)?;
    let (end, _) = rate::read_pair(counter, &mut reference, mask);
    rate::per_second(start, end, PM_FREQUENCY, mask).filter(|&hz| hz > 0)
}

/// The first physical address past those the CPU reaches (CPUID leaf `0x8000_0008`), or past
/// 36 bits when it does not say.
pub fn physical_limit() -> u64 {
    use core::arch::x86_64::__cpuid;
    const ADDRESS_SIZES: u32 = 0x8000_0008;
    let bits = if __cpuid(0x8000_0000).eax >= ADDRESS_SIZES {
        __cpuid(ADDRESS_SIZES).eax & 0xff
    } else {
        36
    };
    1_u64.checked_shl(bits).unwrap_or(u64::MAX)
}

const NO_EXECUTE: u64 = 1 << 63;

/// Turns on no-execute pages, which W^X needs; false if the CPU lacks them or the firmware hides
/// them (Execute Disable turned off).
pub fn enable_no_execute() -> bool {
    use core::arch::x86_64::__cpuid;
    const EXTENDED_FEATURES: u32 = 0x8000_0001;
    const NX: u32 = 1 << 20;
    if __cpuid(0x8000_0000).eax < EXTENDED_FEATURES || __cpuid(EXTENDED_FEATURES).edx & NX == 0 {
        return false;
    }
    // SAFETY: setting EFER.NXE only lets page entries carry the no-execute bit; the CPU reports it.
    unsafe {
        core::arch::asm!(
            "mov ecx, 0xc0000080",
            "rdmsr",
            "or eax, 1 << 11",
            "wrmsr",
            out("ecx") _,
            out("eax") _,
            out("edx") _,
            options(nomem, nostack, preserves_flags),
        );
    }
    true
}

#[inline(never)]
pub unsafe fn enter(root: u64, entry: u64, argument: u64) -> ! {
    // SAFETY: runs with interrupts disabled before the switch; the new tables map this code and the kernel entry.
    unsafe {
        core::arch::asm!(
            "mov rax, cr0",
            "or rax, 1 << 16",
            "mov cr0, rax",
            "mov cr3, r8",
            "jmp r9",
            in("r8") root,
            in("r9") entry,
            in("rdi") argument,
            options(noreturn),
        )
    }
}

/// Writes the cache line at `address` back to memory, for an IOMMU whose table walks do not
/// snoop the CPU's caches.
pub fn flush_line(address: usize) {
    // SAFETY: flushing a cache line only writes it back to memory; the fence orders it.
    unsafe {
        core::arch::asm!("clflush [{}]", "mfence", in(reg) address, options(nostack, preserves_flags));
    }
}
