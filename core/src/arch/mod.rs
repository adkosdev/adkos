//! Attack: none, declares modules and re-exports, with no logic

mod traits;
#[cfg(target_arch = "x86_64")]
mod x86_64;

pub use traits::{Caching, Context, Cpu, EarlyConsole, Entropy, Paging, ProcessSpace, Timer};
#[cfg(target_arch = "x86_64")]
pub use x86_64::Arch;

#[cfg(target_arch = "x86_64")]
pub use x86_64::layout;

/// The page tables of one process, as the architecture keeps them.
#[cfg(target_arch = "x86_64")]
pub type AddressSpace = <Arch as Paging>::Space;
/// What loads a process's address space on a CPU.
#[cfg(target_arch = "x86_64")]
pub type Roots = <Arch as Paging>::Roots;

#[cfg(target_arch = "x86_64")]
pub use x86_64::{
    CHIPSET, IommuEngine, LARGE, MAX_CPUS, PAGE, barrier_costs, claim_message, clear_frame,
    counter_rate, cpu_brand, driven_interrupt_controllers, flush_frame, inject,
    interrupt_controllers, keep_routing, kick, physical_window, port_in, port_out, processor,
    protections, route_legacy, speculation, speculation_left_open, start_clock,
    start_interrupt_remapping, start_iommus, start_processors, start_stolen_time, start_timer,
    switches, take_interrupt, write_frame,
};

#[cfg(all(target_arch = "x86_64", kasan))]
pub use x86_64::{frame_pointer, plain_load, stack_pointer};
