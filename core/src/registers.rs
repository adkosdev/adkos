//! Where the kernel lets firmware tables place the registers it drives, and
//! every access to the ones that lie in memory.
//!
//! Attack: none, applies `adkos_acpi::registers`, attacked there, to the kernel's memory map and
//! to each access

use core::ptr::with_exposed_provenance_mut;

use adkos_acpi::registers::{may_hold_registers, register_at};
use adkos_bootinfo::{MINIMUM_PHYSICAL_WINDOW, MemoryKind, MemoryRegion};

/// Whether `size` bytes of registers may lie at `start`: inside the physical window, above the
/// first MiB and on no [`memory`].
pub fn allowed(regions: &[MemoryRegion], start: u64, size: u64) -> bool {
    let end = start.saturating_add(size);
    may_hold_registers(start, end, MINIMUM_PHYSICAL_WINDOW, memory(regions))
}

/// The ranges of `regions` where no registers may lie, `start..end`: all but the firmware's
/// reserved space, such as RAM or the kernel's image.
pub fn memory(regions: &[MemoryRegion]) -> impl Iterator<Item = (u64, u64)> + '_ {
    regions
        .iter()
        .filter(|region| region.kind != MemoryKind::Reserved)
        .map(|region| (region.start, region.end()))
}

/// What one access to registers moves, aligned to its size.
pub trait Value: Copy {
    /// What a register that is not there reads as.
    const ABSENT: Self;
    /// From the CPU's byte order to a register's, little-endian, or back.
    fn to_le(self) -> Self;
}

macro_rules! value {
    ($($type:ty),*) => {$(
        impl Value for $type {
            const ABSENT: Self = <$type>::MAX;
            fn to_le(self) -> Self {
                <$type>::to_le(self)
            }
        }
    )*};
}

value!(u8, u32, u64);

/// A device's registers, little-endian and mapped for the rest of the boot.
#[derive(Debug, Clone, Copy)]
pub struct Mmio {
    base: usize,
    len: usize,
}

impl Mmio {
    /// The `len` bytes of registers mapped at the virtual address `base`.
    ///
    /// # Safety
    ///
    /// They must stay mapped for the rest of the boot and hold nothing but
    /// registers.
    pub const unsafe fn at(base: usize, len: usize) -> Self {
        Self { base, len }
    }

    fn register<T: Value>(self, offset: usize) -> Option<*mut T> {
        register_at((self.base, self.len), offset, size_of::<T>()).map(with_exposed_provenance_mut)
    }

    /// Whether a register lies whole and aligned `offset` bytes on.
    #[cfg(target_arch = "x86_64")]
    pub fn holds<T: Value>(self, offset: usize) -> bool {
        self.register::<T>(offset).is_some()
    }

    /// The register `offset` bytes on, or all ones where none lies whole and
    /// aligned.
    pub fn read<T: Value>(self, offset: usize) -> T {
        self.register::<T>(offset).map_or(T::ABSENT, |register| {
            // SAFETY: whoever made `self` answers that its registers are mapped, `register` is an aligned one of them, and any bits make a `Value`.
            unsafe { register.read_volatile() }.to_le()
        })
    }

    /// Writes the register `offset` bytes on, if one lies there whole and
    /// aligned.
    pub fn write<T: Value>(self, offset: usize, value: T) {
        if let Some(register) = self.register::<T>(offset) {
            // SAFETY: as in `read`, and registers hold no memory of the kernel's.
            unsafe { register.write_volatile(value.to_le()) };
        }
    }
}
