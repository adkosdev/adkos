//! [`InterruptController`] on `x86_64`: device interrupts are vectors of
//! the local APIC, raised by MSI messages that the IOMMU remaps, and CPUs
//! interrupt each other with the APIC's inter-processor interrupts.
//!
//! Attack: none, passes the calls to `interrupts.rs`, `iommu.rs` and
//! `apic.rs`

use adkos_kernel::Message;
use adkos_kernel::process::Pci;

use super::{Arch, apic, interrupts, iommu};
use crate::arch::InterruptController;

impl InterruptController for Arch {
    /// Claims a free device vector and builds the message for it, through
    /// the device's interrupt remapping entry when remapping is on.
    fn claim_message(device: &Pci, owner: u32) -> Option<Message> {
        iommu::claim_message(device, owner)
    }

    /// The vector's end of interrupt is sent as it arrives.
    fn take_interrupt(interrupt: u32) -> bool {
        interrupts::take(interrupt)
    }

    /// Sends the reschedule vector to the CPU's local APIC.
    fn wake_cpu(cpu: usize) {
        apic::kick(cpu);
    }
}
