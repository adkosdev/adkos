//! The loader's layer for `AArch64`: the encoding of page entries with the 4 KiB granule, the
//! CPU's random numbers, counter and address size, and the jump into the kernel at EL1.
//!
//! The kernel half and the lower half use one root, through `TTBR1_EL1` and `TTBR0_EL1`, as
//! `x86_64` uses one `CR3`; the lower half reaches only the root's first 256 entries, and the
//! kernel replaces both with its own tables (Known debt).
//!
//! Attack: none, reads the CPU's own registers and enters the signed kernel

use adkos_bytes::le;
use adkos_elf::Machine;

use crate::paging::Access;
use crate::uefi::Firmware;

/// The machine whose kernels this loader runs.
pub const MACHINE: Machine = Machine::Aarch64;

/// Where the firmware finds the loader on `AArch64`: the removable-media path.
pub const LOADER_PATH: &str = "\\EFI\\BOOT\\BOOTAA64.EFI";

/// `AArch64` firmware leaves no pages of its own to keep from the system.
pub const FIRMWARE_PARAMETERS: [u64; 0] = [];

/// Bits 1:0 of an entry: a valid entry, and with bit 1 a table above the last level or a
/// page at it; without bit 1 a block (a 1 GiB or 2 MiB page).
const VALID: u64 = 1;
const TABLE_OR_PAGE: u64 = 1 << 1;
/// `AttrIndx` 0: memory attribute 0 of `MAIR_EL1`, normal write-back memory.
const NORMAL_MEMORY: u64 = 0;
/// `AttrIndx` 1: memory attribute 1 of `MAIR_EL1`, device memory.
const DEVICE_MEMORY: u64 = 1 << 2;
/// `AP[2]`: read only. `AP[1]` stays clear, so no page is reachable from EL0.
const READ_ONLY: u64 = 1 << 7;
/// Inner shareable, as every CPU of the machine sees the same memory.
const INNER_SHAREABLE: u64 = 0b11 << 8;
/// The access flag, set so the first access raises no fault.
const ACCESSED: u64 = 1 << 10;
/// `PXN` and `UXN`: the page does not run at EL1, nor at EL0.
const PRIVILEGED_NO_EXECUTE: u64 = 1 << 53;
const USER_NO_EXECUTE: u64 = 1 << 54;
/// The bits of an entry that hold the address of the page or table it points to.
pub const ENTRY_ADDRESS: u64 = 0x0000_ffff_ffff_f000;

/// The entry that maps `physical` as `access` says, as a 1 GiB block at depth 1, a 2 MiB
/// block at depth 2, or a 4 KiB page at depth 3.
pub const fn leaf_entry(physical: u64, access: Access, depth: usize) -> u64 {
    let never_run = PRIVILEGED_NO_EXECUTE | USER_NO_EXECUTE;
    let access = match access {
        Access::Constant => READ_ONLY | never_run | NORMAL_MEMORY,
        Access::Writable => never_run | NORMAL_MEMORY,
        Access::Registers => never_run | DEVICE_MEMORY,
        Access::Executable => READ_ONLY | USER_NO_EXECUTE | NORMAL_MEMORY,
    };
    let kind = if depth < 3 {
        VALID
    } else {
        VALID | TABLE_OR_PAGE
    };
    physical | kind | access | INNER_SHAREABLE | ACCESSED
}

/// The entry that points to the table at `address`; its pages keep the access their own
/// entries give.
pub const fn table_entry(address: u64) -> u64 {
    address | VALID | TABLE_OR_PAGE
}

pub const fn is_present(entry: u64) -> bool {
    entry & VALID != 0
}

/// Whether `entry`, above the last level, points to a table rather than mapping a block.
pub const fn is_table(entry: u64) -> bool {
    entry & (VALID | TABLE_OR_PAGE) == VALID | TABLE_OR_PAGE
}

/// The entry for the first 4 KiB page of the 2 MiB block `entry` maps, with its access.
pub const fn split_entry(entry: u64) -> u64 {
    entry | TABLE_OR_PAGE
}

/// Reads a system register by its name, after an instruction barrier so that a counter
/// read is not taken early.
macro_rules! read_register {
    ($name:literal) => {{
        let value: u64;
        // SAFETY: reading an EL1 or EL0 identification or counter register has no side effects.
        unsafe {
            core::arch::asm!("isb", concat!("mrs {}, ", $name), out(reg) value, options(nomem, nostack, preserves_flags));
        }
        value
    }};
}

/// A word for KASLR from `RNDR` and the firmware's random bytes hashed together, so neither
/// decides it alone, or `None` when neither delivers.
pub fn random(firmware: Option<[u8; 32]>) -> Option<u64> {
    let hardware = hardware_random();
    if hardware.is_none() && firmware.is_none() {
        return None;
    }
    let mut words = [0; 40];
    words[..8].copy_from_slice(&hardware.unwrap_or(0).to_le_bytes());
    words[8..].copy_from_slice(&firmware.unwrap_or_default());
    let mut word = [0; 8];
    word.copy_from_slice(&adkos_sign::sha512(&words)[..8]);
    Some(le::u64(word))
}

/// `RNDR`, when `ID_AA64ISAR0_EL1` reports it (`FEAT_RNG`).
fn hardware_random() -> Option<u64> {
    let features = read_register!("id_aa64isar0_el1");
    if features >> 60 == 0 {
        return None;
    }
    (0..16).find_map(|_| {
        let (value, ok): (u64, u64);
        // SAFETY: the CPU reports RNDR, which only writes its output register and the flags.
        unsafe {
            core::arch::asm!("mrs {}, s3_3_c2_c4_0", "cset {}, ne", out(reg) value, out(reg) ok, options(nomem, nostack));
        }
        (ok != 0 && value != 0 && value != u64::MAX).then_some(value)
    })
}

/// Whether the CPU maps 1 GiB blocks, which every `AArch64` CPU does with the 4 KiB granule.
pub const fn huge_pages() -> bool {
    true
}

/// The virtual counter of the generic timer, which ticks at a fixed rate.
pub fn counter() -> u64 {
    read_register!("cntvct_el0")
}

/// The counter's ticks per second, which the firmware sets in `CNTFRQ_EL0`, or `None` when it
/// left it 0.
pub fn counter_rate(_firmware: &Firmware) -> Option<(u64, &'static str)> {
    let hz = read_register!("cntfrq_el0") & u64::from(u32::MAX);
    (hz > 0).then_some((hz, "cntfrq"))
}

/// The first physical address past those the CPU reaches (`ID_AA64MMFR0_EL1.PARange`).
pub fn physical_limit() -> u64 {
    1_u64 << physical_size().1
}

/// `ID_AA64MMFR0_EL1.PARange`, kept to the 48 bits the loader's entries hold: the code for
/// `TCR_EL1.IPS` and the bits of a physical address.
fn physical_size() -> (u64, u32) {
    match read_register!("id_aa64mmfr0_el1") & 0xf {
        0 => (0, 32),
        1 => (1, 36),
        2 => (2, 40),
        3 => (3, 42),
        4 => (4, 44),
        _ => (5, 48),
    }
}

/// Checks that the loader can hand over on this CPU: only at EL1, since at EL2 the registers
/// it sets are others (Known debt). Pages are always no-execute where asked on `AArch64`.
pub fn prepare_cpu() -> Result<(), &'static str> {
    const EL1: u64 = 1 << 2;
    if read_register!("currentel") & 0b1100 == EL1 {
        Ok(())
    } else {
        Err("the firmware started the loader outside EL1, where it cannot hand over yet")
    }
}

/// Makes the kernel image at `image` safe to run after the loader wrote it: cleans its data
/// cache lines to the point of unification, as the instruction cache does not see the data
/// cache on `AArch64`; `enter` then empties the instruction cache.
pub fn make_executable(image: &[u8]) {
    let line = 4_usize << ((read_register!("ctr_el0") >> 16) & 0xf);
    let range = image.as_ptr_range();
    let first = range.start.addr() & !line.wrapping_sub(1);
    // SAFETY: cleaning cache lines of memory the loader owns only writes them back.
    unsafe {
        core::arch::asm!(
            "2:",
            "dc cvau, {address}",
            "add {address}, {address}, {line}",
            "cmp {address}, {end}",
            "b.lo 2b",
            "dsb ish",
            address = inout(reg) first => _,
            line = in(reg) line,
            end = in(reg) range.end.addr(),
            options(nostack),
        );
    }
}

/// `MAIR_EL1`: attribute 0 normal memory, write-back and allocating, inner and outer;
/// attribute 1 device memory, `nGnRE` (no gathering or reordering, early acknowledgement).
const MAIR: u64 = 0x04_ff;

/// `TCR_EL1` with the 4 KiB granule and walks write-back and inner shareable: two halves of
/// 47 bits, as on `x86_64`, the lower one walking the root's first 256 entries and the upper
/// one its last 256, so neither reaches the other's; and the physical size the CPU reports.
fn translation_control() -> u64 {
    const HALF_47_BITS: u64 = 17;
    const WALKS: u64 = 0b01 << 8 | 0b01 << 10 | 0b11 << 12;
    const GRANULE_4K_UPPER: u64 = 0b10 << 30;
    let lower = HALF_47_BITS | WALKS;
    let upper = (HALF_47_BITS | WALKS) << 16 | GRANULE_4K_UPPER;
    lower | upper | physical_size().0 << 32
}

/// `SCTLR_EL1` for the kernel: the MMU, data and instruction caches and stack alignment
/// checks on, writable pages never run (WXN), little-endian, EL0 cache maintenance, `WFI` and
/// `WFE` trapped, and the bits ARMv8.0 keeps at 1. The EL0 timer's access stays as the
/// firmware left it in `CNTKCTL_EL1`, which the kernel sets.
const SYSTEM_CONTROL: u64 = 1 | 1 << 2 | 1 << 3 | 1 << 12 | 1 << 19 | 0x30d0_0800;

/// The offset of the root's last 256 entries, which `TTBR1_EL1` walks for the upper half; the
/// root is a whole page, so the offset is set as a bit.
const UPPER_HALF_ENTRIES: u64 = 256 * 8;

/// Switches to the tables at `root` and jumps to `entry` with `argument` in `x0`. The switch
/// runs with the MMU off, from this code's identity mapping, so no entry of the firmware's
/// tables meets one of the new; it empties the TLBs and the instruction cache before the MMU
/// comes back. `entry` sets its own stack and exception vectors.
#[inline(never)]
pub unsafe fn enter(root: u64, entry: u64, argument: u64) -> ! {
    let control = translation_control();
    // SAFETY: runs with exceptions masked after boot services, from code the firmware and the
    // new tables both map at its own address, using no memory while the MMU is off.
    unsafe {
        core::arch::asm!(
            "msr daifset, #0xf",
            "dsb sy",
            "mrs x9, sctlr_el1",
            "bic x9, x9, #1",
            "msr sctlr_el1, x9",
            "isb",
            "msr mair_el1, x1",
            "msr ttbr0_el1, x3",
            "msr ttbr1_el1, x6",
            "msr tcr_el1, x2",
            "isb",
            "tlbi vmalle1",
            "dsb nsh",
            "ic iallu",
            "dsb nsh",
            "isb",
            "msr sctlr_el1, x4",
            "isb",
            "br x5",
            in("x1") MAIR,
            in("x2") control,
            in("x3") root,
            in("x6") root | UPPER_HALF_ENTRIES,
            in("x4") SYSTEM_CONTROL,
            in("x5") entry,
            in("x0") argument,
            options(noreturn),
        )
    }
}

/// Writes the cache line at `address` back to memory, for an IOMMU whose table walks do not
/// snoop the CPU's caches.
pub fn flush_line(address: usize) {
    // SAFETY: cleaning a cache line only writes it back to memory; the barrier orders it.
    unsafe {
        core::arch::asm!("dc civac, {}", "dsb sy", in(reg) address, options(nostack, preserves_flags));
    }
}
