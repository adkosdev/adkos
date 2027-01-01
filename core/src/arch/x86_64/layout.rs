//! Where the kernel keeps each of its areas in `x86_64`'s 48-bit address
//! space. The common code takes these addresses from here, so another
//! architecture gives its own map in its layer.
//!
//! Attack: none, fixed addresses chosen by the kernel

use adkos_bootinfo::{PHYSICAL_OFFSET, PHYSICAL_WINDOW_AREA};

/// One past the highest user address: the lower half of the address space
/// but for its last page, so that no `syscall` ends where `sysretq` faults.
pub const USER_END: u64 = (1 << 47) - 4096;
/// The first address of the kernel half, where the loader starts the
/// physical window.
pub const KERNEL_HALF: u64 = 0xffff_8000_0000_0000;
/// KASAN's shadow of the kernel half: 16 TiB above a physical window that
/// the loader of a KASAN kernel keeps under 16 TiB.
#[cfg(kasan)]
pub const SHADOW: u64 = 0xffff_9000_0000_0000;
/// The start of the kernel heap, right above the largest physical window.
pub const HEAP_START: u64 = 0xffff_c000_0000_0000;
/// The end of the kernel heap and the start of the thread stacks.
pub const HEAP_END: u64 = 0xffff_e000_0000_0000;
/// The start of the thread stacks.
pub const STACKS_START: u64 = HEAP_END;
/// The end of the thread stacks and the start of the device registers.
pub const STACKS_END: u64 = 0xffff_f000_0000_0000;
/// The start of the device registers' mappings.
pub const REGISTERS_START: u64 = STACKS_END;

const _: () = assert!(
    USER_END < 1 << 47 && USER_END.is_multiple_of(4096),
    "user code ends on a page, before the first address `sysretq` faults on"
);
const _: () = assert!(
    KERNEL_HALF == PHYSICAL_OFFSET,
    "the window starts the kernel half"
);
const _: () = assert!(
    HEAP_START == PHYSICAL_OFFSET + PHYSICAL_WINDOW_AREA,
    "the heap starts right above the largest window"
);
