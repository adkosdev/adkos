//! Attack: none, declares modules and re-exports, with no logic

mod traits;
#[cfg(target_arch = "x86_64")]
mod x86_64;

pub use traits::Entropy;
#[cfg(target_arch = "x86_64")]
pub use x86_64::Arch;

#[cfg(target_arch = "x86_64")]
pub use x86_64::layout;

#[cfg(target_arch = "x86_64")]
pub use x86_64::{
    AddressSpace, Caching, IommuEngine, LARGE, MAX_CPUS, PAGE, Roots, Serial, barrier_costs,
    chipset_registers, claim_message, clear_frame, counter_rate, cpu, cpu_brand,
    disable_interrupts, enable_interrupts, enter_user, flush_frame, halt, init, initial_frame,
    inject, keep_routing, kick, leave_user, map_framebuffer, map_page, map_registers, milliseconds,
    physical_window, port_in, port_out, processor, protections, read_only, restore_interrupts,
    route_legacy, set_kernel_stack, set_root, share_kernel_half, speculation,
    speculation_left_open, start_clock, start_interrupt_remapping, start_iommus, start_processors,
    start_stolen_time, start_timer, switch, take_interrupt, ticking_cpus, ticks, timestamp, usage,
    wait_for_interrupt, write_frame,
};

#[cfg(all(target_arch = "x86_64", kasan))]
pub use x86_64::{frame_pointer, map_read_only, plain_load, stack_pointer};
