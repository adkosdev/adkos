//! Where firmware may place device registers. ACPI tables name the physical
//! addresses of register blocks (ECAM, IOMMU units, UARTs, timers); a table
//! that lies could point one at memory the kernel uses, and every access to
//! the block would then read or overwrite that memory. Each block a table
//! names is checked here before it is used.
//!
//! Attack: `mutants libs/acpi/src/registers.rs`

/// The first MiB, the legacy area of a PC (the real-mode interrupt vectors,
/// the BIOS data area, video memory and option ROMs), where no modern
/// register block lives.
pub const LOW_MEMORY: u64 = 1 << 20;

/// Whether the block `start..end` may hold device registers: it is not
/// empty, starts at or above [`LOW_MEMORY`], ends at or below `limit`, and
/// overlaps no range of `memory`, each given as `start..end`.
#[must_use]
pub fn may_hold_registers(
    start: u64,
    end: u64,
    limit: u64,
    memory: impl IntoIterator<Item = (u64, u64)>,
) -> bool {
    start < end
        && start >= LOW_MEMORY
        && end <= limit
        && memory
            .into_iter()
            .all(|(first, last)| !overlap((start, end), (first, last)))
}

/// The address of the register of `size` bytes that lies `offset` bytes into the block
/// `(base, len)`, if all of it lies there and it is aligned to its size.
#[must_use]
pub fn register_at((base, len): (usize, usize), offset: usize, size: usize) -> Option<usize> {
    let end = offset.checked_add(size)?;
    let address = base.checked_add(offset)?;
    (end <= len && address.is_multiple_of(size)).then_some(address)
}

/// Whether the block of `count` I/O ports from `first` on may be a UART a table names: aligned to
/// its size, all among the expansion devices' ports of a PC (0x100 to 0x3ff) or all in the space
/// of PCI devices' ports (from 0x1000 on). What lies elsewhere belongs to the chipset at fixed
/// places, such as the interrupt controllers or PCI configuration (0xcf8);
/// [`uart_may_have_ports`](super::uart_may_have_ports) also refuses what the firmware places.
#[must_use]
pub fn may_hold_uart_ports(first: u16, count: u16) -> bool {
    let ports = u32::from(first)..u32::from(first).saturating_add(count.into());
    count != 0
        && first.is_multiple_of(count)
        && [0x100..0x400, 0x1000..0x1_0000]
            .iter()
            .any(|space| space.start <= ports.start && ports.end <= space.end)
}

/// Whether the `size` bytes of registers at `start` share none with the blocks in `taken`, each a
/// start and a size, so that driving one cannot write to the other.
#[must_use]
pub fn stands_apart(
    (start, size): (u64, u64),
    taken: impl IntoIterator<Item = (u64, u64)>,
) -> bool {
    let block = (start, start.saturating_add(size));
    taken
        .into_iter()
        .all(|(other, size)| !overlap(block, (other, other.saturating_add(size))))
}

/// Whether the ranges `a` and `b`, each `start..end`, share an address.
#[must_use]
pub const fn overlap(a: (u64, u64), b: (u64, u64)) -> bool {
    a.0 < b.1 && b.0 < a.1
}
