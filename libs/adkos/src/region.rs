//! Memory the kernel maps for a program and a device at once: what a device
//! reads and writes by DMA, its registers and the screen. Every access to it
//! is here, volatile and checked against the length the kernel mapped.
//!
//! Attack: `libs/adkos/src/region.rs::every_access_stays_inside`

use core::ops::Range;
use core::ptr;

use adkos_abi::{DmaOptions, Error, call, display, map};

use crate::{checked, whole_pages};

/// What one access moves. Only a type that any bytes make and that has no
/// padding may be one, for the `unsafe` below relies on it.
pub trait Value: Copy {}

impl Value for u8 {}
impl Value for u16 {}
impl Value for u32 {}
impl<const N: usize> Value for [u8; N] {}

/// Page-aligned memory mapped for the life of the process.
#[derive(Debug)]
pub struct Region {
    base: *mut u8,
    len: usize,
}

impl Region {
    /// New memory of `bytes`, rounded up to whole pages, for a device that
    /// reaches `address_bits` bits of address, and the address the device uses
    /// for it.
    pub fn dma(handle: u64, bytes: u64, address_bits: u64) -> Result<(Self, u64), Error> {
        let bytes = whole_pages(bytes)?;
        let asked = DmaOptions {
            bytes,
            address_bits,
            subdomain: 0,
        };
        let options = asked.words().map(u64::to_le);
        let mut bus = 0_u64;
        let [at, answer] = [options.as_ptr().addr(), (&raw mut bus).addr()];
        let base = checked(
            call::MAP,
            [handle, at as u64, answer as u64, map::DMA_WITHIN],
        )?;
        Ok((Self::mapped(base, bytes)?, bus))
    }

    /// The registers of the device `handle`.
    pub fn registers(handle: u64) -> Result<Self, Error> {
        let mut bytes = 0_u64;
        let answer = (&raw mut bytes).addr() as u64;
        let base = checked(call::MAP, [handle, 0, answer, map::REGISTERS])?;
        Self::mapped(base, bytes)
    }

    /// The pixels of the display `handle` and the fields that describe it: the
    /// kernel maps `height` rows of `stride` pixels.
    pub fn display(handle: u64) -> Result<(Self, [u64; display::FIELDS]), Error> {
        let mut fields = [0_u64; display::FIELDS];
        let answer = (&raw mut fields).addr() as u64;
        let room = size_of_val(&fields) as u64;
        if checked(call::DESCRIBE, [handle, answer, room, 0])? != room {
            return Err(Error::WrongObject);
        }
        let [_, height, stride, _] = fields;
        let bytes = pixel_bytes(height, stride).ok_or(Error::BadAddress)?;
        let base = checked(call::MAP, [handle, 0, 0, map::DISPLAY])?;
        Ok((Self::mapped(base, bytes)?, fields))
    }

    /// What the kernel answered a call that maps `bytes` at `base`.
    fn mapped(base: u64, bytes: u64) -> Result<Self, Error> {
        let size = |value: u64| usize::try_from(value).map_err(|_| Error::BadAddress);
        Ok(Self {
            base: ptr::with_exposed_provenance_mut(size(base)?),
            len: size(bytes)?,
        })
    }

    /// The page-aligned `memory`, for a test.
    #[cfg(test)]
    pub const fn over(memory: &mut [u8]) -> Self {
        Self {
            base: memory.as_mut_ptr(),
            len: memory.len(),
        }
    }

    pub const fn len(&self) -> usize {
        self.len
    }

    /// The `bytes` of it, to hand over to the device or take back.
    pub fn part(&self, bytes: &Range<usize>) -> Option<*const [u8]> {
        let len = bytes.end.checked_sub(bytes.start)?;
        (bytes.end <= self.len)
            .then(|| ptr::slice_from_raw_parts(self.base.wrapping_add(bytes.start), len))
    }

    /// Whether `count` bytes from `offset` lie inside.
    pub fn holds(&self, offset: usize, count: usize) -> bool {
        offset.checked_add(count).is_some_and(|end| end <= self.len)
    }

    /// Where `count` values from `offset` lie, if they are aligned and inside.
    fn at<T: Value>(&self, offset: usize, count: usize) -> Option<*mut T> {
        let fits = offset.is_multiple_of(align_of::<T>())
            && self.holds(offset, count.checked_mul(size_of::<T>())?);
        fits.then(|| self.base.wrapping_add(offset).cast())
    }

    /// The value at `offset`, read in one access.
    pub fn load<T: Value>(&self, offset: usize) -> Option<T> {
        let place = self.at::<T>(offset, 1)?;
        // SAFETY: the kernel mapped `len` page-aligned readable bytes at `base` for the life of the process, `place` is aligned and in bounds, and any bytes make a `Value`.
        Some(unsafe { place.read_volatile() })
    }

    /// Writes `value` at `offset` in one access. False, and nothing written,
    /// where it is not aligned or passes the end.
    pub fn store<T: Value>(&mut self, offset: usize, value: T) -> bool {
        self.store_all(offset, &[value])
    }

    /// Writes `values` one after another from `offset`, with one check for all.
    /// False, and nothing written, where they are not aligned or pass the end.
    pub fn store_all<T: Value>(&mut self, offset: usize, values: &[T]) -> bool {
        let Some(first) = self.at::<T>(offset, values.len()) else {
            return false;
        };
        for (index, &value) in values.iter().enumerate() {
            // SAFETY: the kernel mapped `len` page-aligned writable bytes at `base` for the life of the process, every one of `values` is aligned and in bounds from `first`, and a `Value` has no padding.
            unsafe { first.wrapping_add(index).write_volatile(value) };
        }
        true
    }
}

/// The bytes of `height` rows of `stride` pixels.
fn pixel_bytes(height: u64, stride: u64) -> Option<u64> {
    height
        .checked_mul(stride)?
        .checked_mul(size_of::<u32>() as u64)
}

#[cfg(test)]
mod tests {
    use super::{Region, pixel_bytes};
    use crate::tests::page;

    #[test]
    fn a_screen_has_four_bytes_a_pixel_of_every_row() {
        assert_eq!(pixel_bytes(3, 5), Some(60));
        assert_eq!(pixel_bytes(0, 5), Some(0));
        assert_eq!(pixel_bytes(1 << 32, 1 << 32), None);
        assert_eq!(pixel_bytes(1 << 31, 1 << 31), None);
    }

    #[test]
    fn every_access_stays_inside() {
        let mut memory = page();
        let mut region = Region::over(&mut memory.0[..16]);
        assert!(region.store(12, 0x0403_0201_u32.to_le()));
        assert!(region.store_all(0, &[[5_u8; 3], [6; 3]]));
        assert_eq!(region.load(12), Some([1_u8, 2, 3, 4]));
        assert_eq!(region.load(3), Some([6_u8; 3]));
        assert!(region.store_all::<u32>(16, &[]));

        assert!(!region.store_all(8, &[u32::MAX; 3]));
        assert!(!region.store_all(6, &[u32::MAX]));
        assert!(!region.store(13, [u8::MAX; 4]));
        assert!(!region.store(usize::MAX, u8::MAX));
        assert!(!region.store_all::<u32>(20, &[]));
        assert_eq!(region.load::<u32>(14), None);
        assert_eq!(region.load::<u16>(16), None);
        assert_eq!(region.load::<u8>(usize::MAX), None);
        assert_eq!(region.part(&(4..17)), None);
        assert_eq!(region.load(8), Some([0_u8; 4]));
        assert!(memory.0[16..].iter().all(|byte| *byte == 0));
    }
}
