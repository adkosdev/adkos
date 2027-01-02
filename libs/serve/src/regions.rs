//! The memory a client lent a driver, each region at the place its number
//! names.
//!
//! Attack: `fuzz serve_block_queue`, `fuzz serve_network_queue`

use crate::block::Page;

/// The most bytes of one region.
pub const MAX_REGION: u64 = 2 << 20;

/// Memory a client lent.
pub trait Region: Page {
    fn bytes(&self) -> u64;
}

/// Up to `COUNT` regions of one client.
#[derive(Debug)]
pub struct Regions<R, const COUNT: usize>([Option<R>; COUNT]);

impl<R, const COUNT: usize> Default for Regions<R, COUNT> {
    fn default() -> Self {
        Self([const { None }; COUNT])
    }
}

impl<R: Region, const COUNT: usize> Regions<R, COUNT> {
    /// Keeps `region` and returns the number that names it, or `None` if it is
    /// longer than [`MAX_REGION`] or `COUNT` are kept.
    pub fn lend(&mut self, region: R) -> Option<u32> {
        if region.bytes() > MAX_REGION {
            return None;
        }
        let (free, number) = self.0.iter_mut().zip(0..).find(|(at, _)| at.is_none())?;
        *free = Some(region);
        Some(number)
    }

    /// Gives up the region `number`, or `None` if there is none.
    pub fn take_back(&mut self, number: u32) -> Option<()> {
        self.0
            .get_mut(usize::try_from(number).ok()?)?
            .take()
            .map(drop)
    }

    /// The region `number` and where in it `bytes` from `offset` start, if all
    /// of them lie there.
    #[must_use]
    pub fn place(&self, number: u32, offset: u64, bytes: u64) -> Option<(&R, usize)> {
        let region = self.0.get(usize::try_from(number).ok()?)?.as_ref()?;
        let inside = offset.checked_add(bytes)? <= region.bytes();
        Some((region, usize::try_from(offset).ok().filter(|_| inside)?))
    }
}
