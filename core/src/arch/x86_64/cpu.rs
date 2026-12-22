//! The CPU of [`Cpu`]: the boot CPU's set-up, its number, its interrupt
//! flag and `HLT`.
//!
//! Attack: none, starts and stops the CPU and masks its interrupts

use super::{Arch, apic, context};
use crate::arch::Cpu;

impl Cpu for Arch {
    fn start_boot_cpu(physical_offset: u64) {
        super::init(physical_offset);
    }

    /// The number the layer stored in a model-specific register of this CPU.
    fn cpu() -> usize {
        super::cpu()
    }

    fn disable_interrupts() -> bool {
        super::disable_interrupts()
    }

    fn restore_interrupts(enabled: bool) {
        super::restore_interrupts(enabled);
    }

    fn enable_interrupts() {
        context::enable_interrupts();
    }

    fn wait_for_interrupt() {
        apic::wait_for_interrupt();
    }

    fn halt() -> ! {
        super::halt()
    }
}
