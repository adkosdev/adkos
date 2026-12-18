//! Where the kernel keeps each of its areas in the upper half of `x86_64`'s
//! 48-bit address space. The common code takes these addresses from here,
//! so another architecture gives its own map in its layer.
//!
//! Attack: none, fixed addresses chosen by the kernel
//!
//! Size: at most 10 code lines

/// The first address of the kernel half; every user address is below it.
pub const KERNEL_HALF: u64 = 0xffff_8000_0000_0000;
/// KASAN's shadow of the kernel half: 16 TiB above a physical window of at
/// most 16 TiB.
#[cfg(kasan)]
pub const SHADOW: u64 = 0xffff_9000_0000_0000;
/// The kernel heap's range.
pub const HEAP_START: u64 = 0xffff_c000_0000_0000;
pub const HEAP_END: u64 = 0xffff_e000_0000_0000;
/// The thread stacks' range, right above the heap.
pub const STACKS_START: u64 = HEAP_END;
pub const STACKS_END: u64 = 0xffff_f000_0000_0000;
/// Where device registers are mapped, right above the stacks.
pub const REGISTERS_START: u64 = STACKS_END;
