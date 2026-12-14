//! `NVMe` arithmetic on values the controller reports, kept apart so host tests reach it.
//!
//! Attack: pending COB-2, fuzz what a hostile disk, USB controller or network
//! card answers

/// The entries a queue gets: the controller's maximum (`CAP.MQES`, a
/// count from zero) capped at `limit`, or `None` when the controller
/// reports fewer than the two entries a queue needs.
#[must_use]
pub fn queue_depth(capabilities: u64, limit: u16) -> Option<u16> {
    let entries = (capabilities & 0xffff).saturating_add(1);
    let depth = u16::try_from(entries).map_or(limit, |entries| entries.min(limit));
    (depth >= 2).then_some(depth)
}

#[cfg(test)]
mod tests {
    use super::queue_depth;

    #[test]
    fn nvme_queue_depth_fits_every_reported_maximum() {
        let depth = |maximum| queue_depth(maximum, 16);
        assert_eq!(depth(0xffff), Some(16));
        assert_eq!(depth(0x03ff), Some(16));
        assert_eq!(depth(0x000f), Some(16));
        assert_eq!(depth(0x0007), Some(8));
        assert_eq!(depth(0x0001), Some(2));
        assert_eq!(depth(0x0000), None);
        assert_eq!(depth(0xffff_0000_0003), Some(4));
        assert_eq!(queue_depth(0xffff, 1), None);
    }
}
