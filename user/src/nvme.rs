//! `NVMe` arithmetic on values the controller reports, kept here so the host tests reach it.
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
