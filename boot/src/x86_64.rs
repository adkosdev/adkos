//! Attack: none, drives the processor or firmware state it set up itself

mod port;

use adkos_acpi::PmTimer;
use adkos_bootinfo::rate;
use adkos_bytes::le;

use adkos_elf::Machine;

use crate::iommu::Tables;
use crate::paging::Access;
use crate::uefi::Firmware;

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

const PRESENT: u64 = 1;
const WRITABLE: u64 = 1 << 1;
const HUGE: u64 = 1 << 7;
const NO_EXECUTE: u64 = 1 << 63;
/// The bits of an entry that hold the address of the page or table it points to.
pub const ENTRY_ADDRESS: u64 = 0x000f_ffff_ffff_f000;

/// The entry that maps `physical` as `access` says, as a 1 GiB page at depth 1, a 2 MiB page
/// at depth 2, or a 4 KiB page at depth 3.
pub const fn leaf_entry(physical: u64, access: Access, depth: usize) -> u64 {
    let bits = match access {
        Access::Constant => PRESENT | NO_EXECUTE,
        // The firmware's MTRRs already keep register ranges out of the cache.
        Access::Writable | Access::Registers => PRESENT | WRITABLE | NO_EXECUTE,
        Access::Executable => PRESENT,
    };
    let size = if depth < 3 { HUGE } else { 0 };
    physical | bits | size
}

/// The entry that points to the table at `address`, which lets each page under it keep the
/// access its own entry gives.
pub const fn table_entry(address: u64) -> u64 {
    address | PRESENT | WRITABLE
}

pub const fn is_present(entry: u64) -> bool {
    entry & PRESENT != 0
}

/// Whether `entry`, above the last level, points to a table rather than mapping a page.
pub const fn is_table(entry: u64) -> bool {
    is_present(entry) && entry & HUGE == 0
}

/// The entry for the first 4 KiB page of the 2 MiB page `entry` maps, with its access.
pub const fn split_entry(entry: u64) -> u64 {
    entry & !HUGE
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

/// A word from `RDSEED` or `RDRAND`, named by the instruction, or `None` when 16 tries give
/// none; only for a CPU that reports the instruction.
macro_rules! hardware_word {
    ($instruction:literal) => {
        (0..16).find_map(|_| {
            let (value, ok): (u64, u8);
            // SAFETY: the caller checked in CPUID that the CPU has the instruction, which only writes its output registers.
            unsafe {
                core::arch::asm!(concat!($instruction, " {}"), "setc {}", out(reg) value, out(reg_byte) ok, options(nomem, nostack));
            }
            (ok != 0 && value != 0 && value != u64::MAX).then_some(value)
        })
    };
}

fn hardware_seed() -> Option<u64> {
    use core::arch::x86_64::{__cpuid, __cpuid_count};
    const RDSEED: u32 = 1 << 18;
    if __cpuid(0).eax < 7 || __cpuid_count(7, 0).ebx & RDSEED == 0 {
        return None;
    }
    hardware_word!("rdseed")
}

fn hardware_random() -> Option<u64> {
    use core::arch::x86_64::__cpuid;
    const RDRAND: u32 = 1 << 30;
    if __cpuid(1).ecx & RDRAND == 0 {
        return None;
    }
    hardware_word!("rdrand")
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

/// The counter's ticks per second and what they were counted against: the ACPI PM timer, or
/// `None` when the firmware lists none or it gives no rate.
pub fn counter_rate(firmware: &Firmware) -> Option<(u64, &'static str)> {
    let timer = adkos_acpi::pm_timer(&Tables, firmware.acpi_rsdp()).ok()??;
    Some((counter_hz_against_pm_timer(timer)?, "pm-timer"))
}

/// The counter's ticks per second, counted against the ACPI PM timer from readings taken in
/// pairs ([`rate`]), or `None` when the timer does not move or gives no rate.
fn counter_hz_against_pm_timer(timer: PmTimer) -> Option<u64> {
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

/// Makes the kernel image the loader wrote safe to run: nothing to do, as the instruction
/// cache of `x86_64` sees every write.
pub const fn make_executable(_image: &[u8]) {}

/// Checks that the loader can hand over on this CPU, and turns on no-execute pages, which W^X
/// needs.
pub fn prepare_cpu() -> Result<(), &'static str> {
    if five_level_paging() {
        return Err(
            "the firmware runs with 5-level paging, which the loader cannot leave yet; turn it off in the firmware settings",
        );
    }
    if enable_no_execute() {
        Ok(())
    } else {
        Err(
            "this CPU cannot mark pages no-execute, which W^X needs; turn on NX (Execute Disable) in the firmware settings",
        )
    }
}

/// Whether the firmware left 5-level paging on (CR4.LA57). The CPU would then read the loader's
/// four levels as five, and it cannot turn the fifth off in 64-bit mode.
fn five_level_paging() -> bool {
    const LA57: u64 = 1 << 12;
    let cr4: u64;
    // SAFETY: the loader runs in ring 0, where reading CR4 has no side effects.
    unsafe {
        core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack));
    }
    cr4 & LA57 != 0
}

/// Turns on no-execute pages; false if the CPU lacks them or the firmware hides them (Execute
/// Disable turned off).
fn enable_no_execute() -> bool {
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
