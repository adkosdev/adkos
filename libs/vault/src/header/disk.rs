//! Finds and stores the two copies of the header on a partition
//! ([the final volume](../../../../docs/volume.md#layout)), and marks a disk
//! that waits for its first setup. A power loss at any step of the setup
//! leaves a disk that still asks for it.
//!
//! Attack: `mutants libs/vault/src/header/disk.rs`,
//! `libs/vault/src/header/disk/power_cuts.rs::a_cut_setup_still_asks_for_a_setup`

#[cfg(test)]
mod power_cuts;

use alloc::vec::Vec;

use super::{COPY, MAX_HEADER, stored_len};
use crate::area;

/// Offsets and lengths on a [`Disk`] are multiples of this many bytes.
pub const UNIT: usize = 4096;
/// What starts the first copy of a disk that waits for its first setup.
pub const SCRATCH: &[u8] = area::SCRATCH;
/// The zeros written at once after a header.
const ZEROS: [u8; UNIT] = [0; UNIT];

/// The partition that holds the volume. Each call answers whether the disk
/// did all of it.
pub trait Disk {
    fn read(&mut self, offset: u64, data: &mut [u8]) -> bool;
    fn write(&mut self, offset: u64, data: &[u8]) -> bool;
    fn flush(&mut self) -> bool;
}

/// What a partition holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Held {
    /// It waits for its first setup.
    Scratch,
    /// The copies that begin like a header, for [`super::read`]; one that
    /// does not, or that the disk could not read, is empty.
    Header([Vec<u8>; 2]),
    /// A volume of an older format, which is installed again.
    Older,
    /// Anything else, which is never opened.
    Unknown,
}

/// What `disk` holds, or `None` when it could read neither copy.
pub fn find(disk: &mut impl Disk) -> Option<Held> {
    let starts = [read_start(disk, 0), read_start(disk, 1)];
    if starts.iter().all(Option::is_none) {
        return None;
    }
    let [first, second] = starts.map(Option::unwrap_or_default);
    if first.starts_with(SCRATCH) {
        return Some(Held::Scratch);
    }
    if first.starts_with(area::MAGIC) || area::OLDER.iter().any(|magic| first.starts_with(magic)) {
        return Some(Held::Older);
    }
    let copies = [read_copy(disk, 0, first), read_copy(disk, 1, second)];
    if copies.iter().all(Vec::is_empty) {
        return Some(Held::Unknown);
    }
    Some(Held::Header(copies))
}

/// Marks `disk` as waiting for its first setup and drops every header it
/// held, so none is chosen later for its higher generation.
#[must_use]
pub fn mark_scratch(disk: &mut impl Disk) -> bool {
    let mut start = ZEROS;
    for (to, from) in start.iter_mut().zip(SCRATCH) {
        *to = *from;
    }
    disk.write(offset(0), &start) && disk.flush() && disk.write(offset(1), &ZEROS) && disk.flush()
}

/// Begins the setup of a volume with its `first` header, one being made. It
/// goes in the second copy, so that the first keeps asking for the setup
/// until [`super::Proved::replace`] writes the finished header over it.
#[must_use]
pub fn begin(disk: &mut impl Disk, first: &[u8]) -> bool {
    mark_scratch(disk) && store(disk, 1, first)
}

/// Writes `header` as the copy at `place`, 0 or 1, with zeros up to its end,
/// and flushes it.
#[must_use]
pub fn store(disk: &mut impl Disk, place: usize, header: &[u8]) -> bool {
    if place > 1 || header.is_empty() || header.len() > MAX_HEADER {
        return false;
    }
    let mut stored = Vec::from(header);
    stored.resize(header.len().next_multiple_of(UNIT), 0);
    let start = offset(place);
    let mut zeros = (stored.len()..COPY).step_by(UNIT);
    disk.write(start, &stored)
        && zeros.all(|at| disk.write(start.saturating_add(at as u64), &ZEROS))
        && disk.flush()
}

const fn offset(place: usize) -> u64 {
    if place == 0 { 0 } else { COPY as u64 }
}

fn read_start(disk: &mut impl Disk, place: usize) -> Option<Vec<u8>> {
    let mut start = Vec::from(ZEROS);
    disk.read(offset(place), &mut start).then_some(start)
}

/// The whole units that hold the header beginning with `start`; empty when
/// none does or the disk cannot read it.
fn read_copy(disk: &mut impl Disk, place: usize, start: Vec<u8>) -> Vec<u8> {
    let Some(len) = stored_len(&start) else {
        return Vec::new();
    };
    let mut copy = start;
    copy.resize(len.next_multiple_of(UNIT), 0);
    let rest = copy.get_mut(UNIT..).unwrap_or_default();
    let read = rest.is_empty() || disk.read(offset(place).saturating_add(UNIT as u64), rest);
    if read { copy } else { Vec::new() }
}
