//! Erasing a disk ([installer](../../../docs/installer.md#erasing-a-disk)):
//! the header of every volume on it goes first, and with it the only copy of
//! the volume's key, then the partition table that says where they were.
//!
//! Attack: `mutants user/src/disk_parts/erasing.rs`

use alloc::vec::Vec;

use adkos_gpt::installed::{ENDS, TABLE, seal};
use adkos_gpt::{BLOCK, DATA, TABLE_BUFFER, Table};
use adkos_protocols::install::Contents;
use adkos_vault::header::disk::{Held, UNIT, find};
use adkos_vault::header::{COPY, FILE_SYSTEM};

use super::{Driver, PIECE, Span, blocks};

/// The blocks at the start of a volume that hold both copies of its header.
const HEADERS: u64 = FILE_SYSTEM / BLOCK as u64;
/// The bytes of the blocks at one end of a disk that hold a copy of the table.
const TABLE_ENDS: usize = 2 * BLOCK + TABLE;
const _: () = assert!(TABLE_ENDS as u64 == ENDS * BLOCK as u64);
const ZEROS: [u8; PIECE] = [0; PIECE];

/// What the disk of `sectors` that `client` drives holds, for [`erase`].
pub fn contents(client: impl Driver, sectors: u64) -> Contents {
    let mut whole = Span::whole(client, sectors);
    Listed::on(&mut whole).contents(&mut whole)
}

/// Zeroes both copies of the header of every volume on the disk of `sectors`
/// that `client` drives, in the data partitions that either copy of its table
/// lists and at the start of the disk, and then writes an empty table that names
/// the disk `guid`. Answers what the disk held as it was erased, and `None` when
/// the disk did not do all of it: while a header in a partition may be left, the
/// old table is too, so that asked again it finds the same volumes.
#[must_use]
pub fn erase(client: impl Driver, sectors: u64, guid: [u8; 16]) -> Option<Contents> {
    let mut whole = Span::whole(client, sectors);
    let mut listed = Listed::on(&mut whole);
    let held = listed.contents(&mut whole);
    let refused = listed
        .parts
        .iter()
        .filter(|part| !clear_headers(part))
        .count();
    if refused != 0 || !clear_headers(&whole) {
        return None;
    }
    seal(&mut whole, &[0; TABLE], guid)?;
    whole.client.flush().then_some(held)
}

/// Where a disk may hold a volume, as far as its partition table says.
struct Listed<C> {
    /// Every data partition in either copy of the table.
    parts: Vec<Span<C>>,
    /// Whether a copy of the table is whole.
    has_table: bool,
    /// Whether the blocks of both copies could be read.
    is_read: bool,
}

impl<C: Driver> Listed<C> {
    fn on(whole: &mut Span<C>) -> Self {
        let mut buffer = alloc::vec![0; TABLE_BUFFER];
        let backup = whole.len.saturating_sub(ENDS);
        let mut ends = alloc::vec![0; TABLE_ENDS];
        let is_read = [0, backup]
            .iter()
            .all(|&start| whole.read_from(start, &mut ends));
        let mut listed = Self {
            parts: Vec::new(),
            has_table: false,
            is_read,
        };
        if let Some(table) = Table::primary(whole, &mut buffer) {
            listed.add(&table, whole);
        }
        if let Some(table) = Table::backup(whole, &mut buffer) {
            listed.add(&table, whole);
        }
        listed
    }

    fn add(&mut self, table: &Table<'_>, whole: &Span<C>) {
        self.has_table = true;
        for (_, partition) in table.of_kind(DATA) {
            let part = whole.within(partition.first, blocks(partition));
            let is_known = self
                .parts
                .iter()
                .any(|known| (known.start, known.len) == (part.start, part.len));
            if !is_known {
                self.parts.push(part);
            }
        }
    }

    /// What the disk `whole` holds, which may itself be one volume.
    fn contents(&mut self, whole: &mut Span<C>) -> Contents {
        let mut held = self.parts.iter_mut().chain([whole]).map(volume_in);
        if !self.is_read {
            Contents::Unlisted
        } else if self.has_table {
            let may_hold = held.any(|held| held != Some(false));
            if may_hold {
                Contents::Volume
            } else {
                Contents::None
            }
        } else if held.any(|held| held == Some(true)) {
            Contents::Volume
        } else {
            Contents::Unlisted
        }
    }
}

/// Whether `part` starts as a volume does, or `None` when a copy of the header
/// that would say so cannot be read.
fn volume_in<C: Driver>(part: &mut Span<C>) -> Option<bool> {
    let (mut first, mut second) = ([0; UNIT], [0; UNIT]);
    for (copy, start) in [&mut first, &mut second].into_iter().enumerate() {
        let at = copy.saturating_mul(COPY / BLOCK) as u64;
        let is_inside = part.place(at, UNIT).is_some();
        if is_inside && !part.read_from(at, start) {
            return None;
        }
    }
    Some(match find(part) {
        None | Some(Held::Unknown) => false,
        Some(Held::Scratch) => second != [0; UNIT],
        Some(Held::Header(_) | Held::Older) => true,
    })
}

/// Writes zeros over the headers at the start of `part`, all it can of them,
/// and answers whether the disk took them all.
fn clear_headers<C: Driver>(part: &Span<C>) -> bool {
    let len = part.len.min(HEADERS);
    let pieces = (0..len).step_by(PIECE / BLOCK);
    let written = pieces
        .clone()
        .filter(|&at| {
            let bytes = usize::try_from(len.saturating_sub(at))
                .map_or(PIECE, |left| left.saturating_mul(BLOCK).min(PIECE));
            ZEROS
                .get(..bytes)
                .is_some_and(|zeros| part.write_from(at, zeros))
        })
        .count();
    part.client.flush() && written == pieces.count()
}

#[cfg(test)]
mod tests;
