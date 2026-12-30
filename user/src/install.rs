//! What `install` decides about the disks it lists: which text confirms a
//! disk, and where the partitions of an installed disk go
//! ([installer](../../docs/installer.md)).
//!
//! Attack: pending COB-3, logic moved to libraries with host tests, fuzz and
//! mutants

use adkos_gpt::installed::{self, Mode, PARTITIONS, Part, SLOT_BLOCKS, STAGING_BLOCKS};
use adkos_protocols::install::{Failure, MAX_NAME};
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

    /// What the person types back to install on this disk or erase it: the end of its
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

/// The place among `disks` of the one called `name`, and what confirms it.
///
/// # Errors
///
/// No disk has that name, it is the install image's own, no disk is or more
/// than one, so that it may be, or nothing tells the person which disk the name means.
pub fn choose<'a>(disks: &'a [Found], name: &str) -> Result<(usize, &'a [u8]), Failure> {
    let (index, disk) = disks
        .iter()
        .enumerate()
        .find(|(_, disk)| disk.name.as_bytes() == name.as_bytes())
        .ok_or(Failure::NotFound)?;
    if disk.own {
        return Err(Failure::Own);
    }
    if disks.iter().filter(|disk| disk.own).count() != 1 {
        return Err(Failure::NoImage);
    }
    let expected = disk.confirmation(disks).ok_or(Failure::Alike)?;
    Ok((index, expected))
}

/// The partitions of an installed disk of `sectors`, in the order of
/// [`KINDS`]: an ESP of `esp` sectors, base slots of `slot` sectors and at
/// least [`SLOT_BLOCKS`], staging, and the data partition taking the rest,
/// with `uniques` as their unique GUIDs, base slot A confirmed, so the disk
/// boots it, and the data partition naming `mode`. `None` when the disk is
/// too small.
#[must_use]
pub fn parts(
    sectors: u64,
    esp: u64,
    slot: u64,
    uniques: [[u8; 16]; PARTITIONS],
    mode: Mode,
) -> Option<[Part; PARTITIONS]> {
    let slot = slot.max(SLOT_BLOCKS);
    let data = installed::rest(sectors, [esp, slot, slot, STAGING_BLOCKS])?;
    let blocks = [esp, slot, slot, STAGING_BLOCKS, data];
    let mut parts = blocks.map(|blocks| Part {
        blocks,
        unique: [0; 16],
        attributes: 0,
    });
    for (part, unique) in parts.iter_mut().zip(uniques) {
        part.unique = unique;
    }
    parts[1].attributes = installed::CONFIRMED.attributes(0);
    parts[4].attributes = mode.attributes();
    Some(parts)
}

/// The mode `asked` names, `None` for one this installer does not know.
#[must_use]
pub const fn mode(asked: adkos_protocols::install::Mode) -> Option<Mode> {
    match asked {
        adkos_protocols::install::Mode::Strict => Some(Mode::Strict),
        adkos_protocols::install::Mode::NoIommu => Some(Mode::NoIommu),
        adkos_protocols::install::Mode::UnprovenTpm => Some(Mode::UnprovenTpm),
        _ => None,
    }
}

/// Fills `entries` with `parts` and answers where each starts and how many
/// sectors it takes.
#[must_use]
pub fn layout(
    parts: &[Part; PARTITIONS],
    entries: &mut [u8; installed::TABLE],
) -> Option<[(u64, u64); PARTITIONS]> {
    let (starts, _) = installed::table(entries, parts)?;
    let mut layout = [(0, 0); PARTITIONS];
    for ((place, first), part) in layout.iter_mut().zip(starts).zip(parts) {
        *place = (first, part.blocks);
    }
    Some(layout)
}

/// The one item that is `Some`, or `None` when none or more than one is:
/// the install image is the only disk holding the booted slot, or `install`
/// copies from no disk.
pub fn sole<T>(items: impl IntoIterator<Item = Option<T>>) -> Option<T> {
    let mut found = items.into_iter().flatten();
    let first = found.next()?;
    found.next().is_none().then_some(first)
}

/// What an `install` failure means to the person who typed the line, and
/// what to type next.
#[must_use]
pub const fn explain(failure: Failure) -> &'static str {
    match failure {
        Failure::NotFound => "no disk attached has that name; ls disk lists them",
        Failure::Own => "that is the install image's own disk; pick another from ls disk",
        Failure::Unconfirmed => "what was typed does not name that disk, so nothing was written",
        Failure::Alike => {
            "another disk has the same model and size and no serial tells them apart; detach one"
        }
        Failure::TooSmall => "the disk is too small for adkos",
        Failure::Failed => "a read or write on the disk failed; nothing more is known",
        Failure::NoImage => {
            "the install image that booted was not found on just one disk, so none is written"
        }
        _ => "the install service refused it for a reason newer than this shell",
    }
}

#[cfg(test)]
mod tests;
