//! The driver of the boot scenarios that dies while its device can still
//! write to its memory, on a machine without an IOMMU: `fault` with QEMU's
//! `rtl8139` network card, which writes whenever the host sends it a packet.
//!
//! Attack: none, only images built for the boot scenarios drive the card

use crate::{Driven, Mode, PAGE_SIZE, Platform, claim_registers, pci, process};

const CARD: (u16, u16) = (0x10ec, 0x8139);
/// The BAR of the card's registers in memory.
const BAR: u8 = 0x14;
/// The driver's process id, that of `pong`, which ended before the drivers
/// start, and its argument.
pub const PROCESS: u32 = crate::PONG;
pub const ARGUMENT: u64 = 9;

/// The card with its registers claimed as any driver's, in test mode, which
/// gives it DMA without an IOMMU.
pub fn claim(
    platform: &mut impl Platform,
    claims: &mut pci::Claims,
    functions: &[process::Pci],
    mode: Mode,
) -> Option<Driven> {
    if !cfg!(feature = "scenarios") || mode != Mode::SelfTest || platform.iommu().0 {
        return None;
    }
    let pci = functions.iter().find(|pci| (pci.vendor, pci.id) == CARD)?;
    let process::Object::Registers { base, .. } = claim_registers(platform, claims, pci, BAR)?
    else {
        return None;
    };
    let size = PAGE_SIZE;
    Some((PROCESS, process::Object::Registers { base, size }, *pci))
}
