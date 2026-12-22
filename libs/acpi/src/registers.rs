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
