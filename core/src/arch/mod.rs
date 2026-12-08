#[cfg(target_arch = "x86_64")]
mod x86_64;

#[cfg(target_arch = "x86_64")]
pub use x86_64::{
    AddressSpace, LARGE, MAX_CPUS, PAGE, Roots, Serial, apic_id, chipset_registers, claim_vector,
    clear_frame, cpu, cpu_brand, disable_interrupts, enable_interrupts, enter_user, flush_frame,
    halt, hardware_random, hardware_seed, init, initial_apic_id, initial_frame, inject, jitter,
    keep_routing, leave_user, map_framebuffer, map_page, map_registers, message_address,
    physical_window, port_in, port_out, protections, random, restore_interrupts, route_legacy,
    set_kernel_stack, set_root, share_kernel_half, speculation, speculation_left_open,
    start_processors, start_timer, switch, take_interrupt, ticks, usage, wait_for_interrupt,
    write_frame, x2apic,
};

#[cfg(all(target_arch = "x86_64", kasan))]
pub use x86_64::{frame_pointer, map_read_only, plain_load, stack_pointer};
