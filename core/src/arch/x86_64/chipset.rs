//! [`Chipset`] on `x86_64`: the top of the 32-bit space the chipset keeps,
//! the local and I/O APICs, ISA lines routed through the I/O APICs, and the
//! I/O port instructions.
//!
//! Attack: none, passes the calls to `ioapic.rs` and the port functions of `mod.rs`

use alloc::vec::Vec;

use adkos_kernel::process::GrantedPort;

use super::{Arch, ioapic};
use crate::arch::Chipset;

impl Chipset for Arch {
    fn chipset_space() -> Vec<(u64, u64)> {
        Vec::from([ioapic::CHIPSET])
    }

    fn interrupt_ranges() -> Vec<(u64, u64)> {
        ioapic::interrupt_controllers()
    }

    fn interrupt_controller_registers() -> Vec<(u64, u64)> {
        ioapic::driven_interrupt_controllers()
    }

    fn route_legacy_line(line: u8, owner: u32) -> Option<u32> {
        ioapic::route_legacy(line, owner).map(u32::from)
    }

    fn read_port(port: GrantedPort) -> u32 {
        super::port_in(port)
    }

    fn write_port(port: GrantedPort, value: u32) {
        super::port_out(port, value);
    }
}
