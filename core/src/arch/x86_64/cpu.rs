//! The CPU of [`Cpu`]: the boot CPU's set-up, its number, its interrupt
//! flag, `HLT` and the machine's restart.
//!
//! Ports (1): the machine's reset register, at the port the FADT gives.
//!
//! Attack: none, starts and stops the CPU and masks its interrupts

use adkos_acpi::ResetRegister;

use super::port::Port;
use super::{Arch, apic, context, interrupts, timestamp};
use crate::arch::Cpu;

/// How long the reset register may take to restart the machine, in counts of
/// the CPU's counter: at least 20 ms at 5 GHz.
const RESET_TAKES: u64 = 100_000_000;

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

    fn stop_others() {
        apic::interrupt_others();
    }

    fn restart(register: Option<ResetRegister>) -> ! {
        if let Some(ResetRegister { port, value }) = register {
            Port::of_firmware(port).write(value);
            let start = timestamp();
            while timestamp().saturating_sub(start) < RESET_TAKES {
                core::hint::spin_loop();
            }
        }
        interrupts::triple_fault()
    }
}
