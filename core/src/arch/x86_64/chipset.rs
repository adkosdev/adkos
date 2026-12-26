//! [`Chipset`] on `x86_64`: the top of the 32-bit space the chipset keeps,
//! the local and I/O APICs, ISA lines routed through the I/O APICs, and the
//! I/O port instructions.
//!
//! Attack: none, passes the calls to `ioapic.rs` and the port functions of `mod.rs`

use alloc::vec::Vec;

use super::Arch;
use crate::arch::Chipset;

impl Chipset for Arch {
    fn chipset_space() -> Vec<(u64, u64)> {
        Vec::from([super::ioapic::CHIPSET])
    }

    fn interrupt_ranges() -> Vec<(u64, u64)> {
        super::ioapic::interrupt_controllers()
    }

    fn interrupt_controller_registers() -> Vec<(u64, u64)> {
        super::ioapic::driven_interrupt_controllers()
    }

    fn route_legacy_line(line: u8, owner: u32) -> Option<u32> {
        super::ioapic::route_legacy(line, owner).map(u32::from)
    }

    fn read_port(port: u16, width: u8) -> u32 {
        super::port_in(port, width)
    }

    fn write_port(port: u16, value: u32, width: u8) {
        super::port_out(port, value, width);
    }
}
