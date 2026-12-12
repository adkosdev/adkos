//! The architecture layer. Each architecture gives the same functions; among
//! them the system clock, `milliseconds` since the timer started, read from
//! a free-running counter so that time a CPU does not run still counts, and
//! `clock_is_steady`, whether that counter keeps its rate. On `x86_64` the
//! counter is the time-stamp counter, its rate measured against the ACPI PM
//! timer or the PIT; on `aarch64` it is to be `CNTVCT_EL0`, at the rate
//! `CNTFRQ_EL0` gives, checked against the loader's own measure.

#[cfg(target_arch = "x86_64")]
mod x86_64;

#[cfg(target_arch = "x86_64")]
pub use x86_64::{
    AddressSpace, Caching, IommuEngine, LARGE, MAX_CPUS, PAGE, Roots, Serial, barrier_costs,
    chipset_registers, claim_message, clear_frame, clock_is_steady, cpu, cpu_brand,
    disable_interrupts, enable_interrupts, enter_user, flush_frame, halt, hardware_random,
    hardware_seed, init, initial_frame, inject, jitter, keep_routing, leave_user, map_framebuffer,
    map_page, map_registers, milliseconds, physical_window, port_in, port_out, processor,
    protections, random, read_only, restore_interrupts, route_legacy, set_kernel_stack, set_root,
    share_kernel_half, speculation, speculation_left_open, start_interrupt_remapping, start_iommus,
    start_processors, start_timer, switch, take_interrupt, ticks, timestamp, usage,
    wait_for_interrupt, write_frame,
};

#[cfg(all(target_arch = "x86_64", kasan))]
pub use x86_64::{frame_pointer, map_read_only, plain_load, stack_pointer};
