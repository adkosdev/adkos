//! Attack: `libs/disk/src/virtio.rs::a_request_fits_in_the_descriptor_the_device_takes`
//!
//! Virtio (Virtual I/O Device 1.2): the configuration of a block device.

/// The bytes that every disk driver moves at once.
const PAGE: usize = 4096;

/// The most bytes of a descriptor, in whole pages and up to `limit`, for a
/// device whose `size_max` is `said`. `None` if it takes less than a page.
#[must_use]
pub fn longest(said: u64, limit: usize) -> Option<usize> {
    let said = usize::try_from(said).unwrap_or(limit);
    let pages = said.min(limit) / PAGE;
    (pages > 0).then_some(pages.saturating_mul(PAGE))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_fits_in_the_descriptor_the_device_takes() {
        for (said, most) in [
            (0, None),
            (1, None),
            (4095, None),
            (4096, Some(4096)),
            (8191, Some(4096)),
            (8192, Some(8192)),
            (32 << 10, Some(32 << 10)),
            (64 << 10, Some(32 << 10)),
            (u64::from(u32::MAX), Some(32 << 10)),
        ] {
            assert_eq!(longest(said, 32 << 10), most, "{said}");
        }
    }
}
