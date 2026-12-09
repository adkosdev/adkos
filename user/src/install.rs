//! What `install` decides about the disks it lists: which text confirms a
//! disk, and where the partitions of an installed disk go
//! ([installer](../../docs/installer.md)).

use adkos_gpt::installed::{self, PARTITIONS, Part, STAGING_BLOCKS};
use adkos_proto::install::MAX_NAME;
use adkos_serve::block::{Identity, shown};

use super::Text;

/// The names of the partitions of an installed disk, in the order of
/// [`installed::KINDS`].
pub const KINDS: [&str; PARTITIONS] = ["esp", "slot-a", "slot-b", "staging", "data"];

/// A disk attached, as `install` lists it.
#[derive(Debug)]
pub struct Found {
    /// Its bus and order on that bus, such as `nvme0`.
    pub name: Text<MAX_NAME>,
    pub sectors: u64,
    pub identity: Identity,
    /// Whether it holds the base slot the loader booted.
    pub own: bool,
}

impl Found {
    /// Whether `other` is this disk: no two disks share a name.
    fn is(&self, other: &Self) -> bool {
        self.name.as_bytes() == other.name.as_bytes()
    }

    /// The end of its serial number that tells it from the other `disks`.
    #[must_use]
    pub fn telling_end<'a>(&'a self, disks: &'a [Self]) -> &'a [u8] {
        let others = disks.iter().filter(|other| !other.is(self));
        self.identity
            .telling_end(others.map(|other| &other.identity))
    }

    /// What the person types back to install on this disk: the end of its
    /// serial number that tells it from the other `disks`, else its model,
    /// else its name. `None` when there is no such end and another disk
    /// shows the same model and has the same size, so neither tells the
    /// person which disk it is.
    #[must_use]
    pub fn confirmation<'a>(&'a self, disks: &'a [Self]) -> Option<&'a [u8]> {
        let end = self.telling_end(disks);
        if !end.is_empty() {
            return Some(end);
        }
        let model = self.identity.model();
        let alike = disks.iter().any(|other| {
            !other.is(self) && other.sectors == self.sectors && same(other.identity.model(), model)
        });
        match (alike, model.is_empty()) {
            (true, _) => None,
            (false, false) => Some(model),
            (false, true) => Some(self.name.as_bytes()),
        }
    }
}

/// Whether `one` and `other` look the same on the console.
fn same(one: &[u8], other: &[u8]) -> bool {
    one.iter()
        .map(|&byte| shown(byte))
        .eq(other.iter().map(|&byte| shown(byte)))
}

/// Whether `typed` is `expected` as the console shows it, each space as `_`.
#[must_use]
pub fn confirms(expected: &[u8], typed: &str) -> bool {
    !expected.is_empty() && expected.iter().map(|&byte| shown(byte)).eq(typed.bytes())
}

/// Where each partition of [`KINDS`] starts and how many sectors it takes
/// on a disk of `sectors`, for an ESP of `esp` sectors and base slots of
/// `slot`, the data partition taking the rest. `None` when the disk is too
/// small.
#[must_use]
pub fn layout(sectors: u64, esp: u64, slot: u64) -> Option<[(u64, u64); PARTITIONS]> {
    let sizes = [esp, slot, slot, STAGING_BLOCKS];
    let data = installed::rest(sectors, sizes)?;
    let blocks = [esp, slot, slot, STAGING_BLOCKS, data];
    let parts = blocks.map(|blocks| Part {
        blocks,
        unique: [0; 16],
        attributes: 0,
    });
    let mut entries = [0; installed::TABLE];
    let (starts, _) = installed::table(&mut entries, &parts)?;
    let mut layout = [(0, 0); PARTITIONS];
    for ((place, first), blocks) in layout.iter_mut().zip(starts).zip(blocks) {
        *place = (first, blocks);
    }
    Some(layout)
}

#[cfg(test)]
mod tests;
