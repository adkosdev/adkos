//! Attack: none, declares modules and re-exports, with no logic

#[cfg(target_arch = "aarch64")]
mod aarch64;
#[cfg(target_arch = "x86_64")]
mod traits;
#[cfg(target_arch = "x86_64")]
mod x86_64;

#[cfg(target_arch = "aarch64")]
pub use aarch64::{Pl011, halt};

#[cfg(target_arch = "x86_64")]
pub use traits::{
    Caching, Chipset, Context, Cpu, DeviceIsolation, EarlyConsole, Entropy, InterruptController,
    Iommu, Paging, ProcessSpace, Timer,
};
#[cfg(target_arch = "x86_64")]
pub use x86_64::Arch;

#[cfg(target_arch = "x86_64")]
pub use x86_64::{OWN_CALLS, layout, switches};

/// The page tables of one process, as the architecture keeps them.
#[cfg(target_arch = "x86_64")]
pub type AddressSpace = <Arch as Paging>::Space;
/// What loads a process's address space on a CPU.
#[cfg(target_arch = "x86_64")]
pub type Roots = <Arch as Paging>::Roots;
/// One IOMMU unit's translation of device DMA, as the architecture drives it.
#[cfg(target_arch = "x86_64")]
pub type IommuEngine = <Arch as Iommu>::Engine;

#[cfg(target_arch = "x86_64")]
pub use x86_64::{
    LARGE, MAX_CPUS, PAGE, barrier_costs, clear_frame, counter_rate, cpu_brand, flush_frame,
    inject, keep_routing, keep_timers, open_interrupt_calls, physical_window, processor,
    protections, speculation, speculation_left_open, start_clock, start_interrupt_remapping,
    start_iommus, start_processors, start_stolen_time, start_timer, state_left, write_frame,
};

#[cfg(all(target_arch = "x86_64", kasan))]
pub use x86_64::{frame_pointer, plain_load, stack_pointer};
