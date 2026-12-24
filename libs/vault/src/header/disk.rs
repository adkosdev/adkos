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

use super::{COPY, FILE_SYSTEM, MAX_HEADER, State, read, stored_len, whole};

/// Offsets and lengths on a [`Disk`] are multiples of this many bytes.
pub const UNIT: usize = 4096;
const FILE_SYSTEM_BLOCK: u64 = UNIT as u64;
/// What starts the first copy of a disk that waits for its first setup.
pub const SCRATCH: &[u8] = b"adkos-scratch";
/// The magics of older formats, which are refused: `adkos-crypt4`, whose
/// header took eight sectors, `adkos-crypt3`, whose header did not name what
/// sealed its blob, `adkos-crypt2`, with one copy of the header, and the
/// first, whose key came from the TPM alone. The NUL ends each magic, so none
/// is a prefix of another.
const OLDER: [&[u8]; 4] = [
    b"adkos-crypt4\0",
    b"adkos-crypt3\0",
    b"adkos-crypt2\0",
    b"adkos-crypt\0",
];
/// The zeros written at once after a header.
const ZEROS: [u8; UNIT] = [0; UNIT];

/// The partition that holds the volume. Each call answers whether the disk
/// did all of it.
pub trait Disk {
    fn read(&mut self, offset: u64, data: &mut [u8]) -> bool;
    fn write(&mut self, offset: u64, data: &[u8]) -> bool;
    fn flush(&mut self) -> bool;
}

/// How much of a header the disk took.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stored {
    /// All of it, and nothing older is left.
    Whole,
    /// The header is there, but the disk refused to clear what lies past it
    /// or to replace the other copy, where a removed slot may be left.
    OldLeft,
    /// It may not be there.
    Failed,
}

/// What a partition holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Held {
    /// It waits for its first setup.
    Scratch,
    /// The copies that begin like a header, for [`super::read`]; one that
    /// does not, or that the disk could not read, is empty, and one that is
    /// not whole is cut to its first unit.
    Header([Vec<u8>; 2]),
    /// A volume of an older format, which is installed again.
    Older,
    /// Anything else, which is never opened.
    Unknown,
}

impl Held {
    /// Whether these are the copies of a volume whose first setup a power
    /// loss cut short, in a partition of `partition` bytes: it holds no data
    /// yet and is set up again.
    #[must_use]
    pub fn is_unfinished(&self, partition: u64) -> bool {
        let Self::Header([first, second]) = self else {
            return false;
        };
        read([first, second], partition)
            .is_ok_and(|copies| copies.claims().state() == State::BeingMade)
    }
}

/// The length in bytes of the file system of a new volume in a partition of
/// `partition` bytes; `None` when it has no room for one.
#[must_use]
pub fn file_system_len(partition: u64) -> Option<u64> {
    let len = partition.checked_sub(FILE_SYSTEM)?;
    let blocks = len / FILE_SYSTEM_BLOCK;
    (blocks != 0).then(|| blocks.saturating_mul(FILE_SYSTEM_BLOCK))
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
    if OLDER.iter().any(|magic| first.starts_with(magic)) {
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
    mark_scratch(disk) && store(disk, 1, first) != Stored::Failed
}

/// Stores `header` in the copy at `place`, 0 or 1, and, once it is there, in
/// the other. A disk that refuses the other still holds the header, and one
/// that refuses the first keeps the other as it was.
#[must_use]
pub fn store_both(disk: &mut impl Disk, place: usize, header: &[u8]) -> Stored {
    let first = store(disk, place, header);
    if first == Stored::Failed {
        return first;
    }
    match store(disk, usize::from(place == 0), header) {
        Stored::Whole => first,
        Stored::OldLeft | Stored::Failed => Stored::OldLeft,
    }
}

/// Writes `header` as the copy at `place`, 0 or 1, with zeros up to its end,
/// and flushes it.
fn store(disk: &mut impl Disk, place: usize, header: &[u8]) -> Stored {
    if place > 1 || header.is_empty() || header.len() > MAX_HEADER {
        return Stored::Failed;
    }
    let mut stored = Vec::from(header);
    stored.resize(header.len().next_multiple_of(UNIT), 0);
    let start = offset(place);
    if !disk.write(start, &stored) {
        return Stored::Failed;
    }
    let mut left = Stored::Whole;
    for at in (stored.len()..COPY).step_by(UNIT) {
        if !disk.write(start.saturating_add(at as u64), &ZEROS) {
            left = Stored::OldLeft;
        }
    }
    if disk.flush() { left } else { Stored::Failed }
}

const fn offset(place: usize) -> u64 {
    if place == 0 { 0 } else { COPY as u64 }
}

fn read_start(disk: &mut impl Disk, place: usize) -> Option<Vec<u8>> {
    let mut start = Vec::from(ZEROS);
    disk.read(offset(place), &mut start).then_some(start)
}

/// The units that hold the header beginning with `start`; empty when none
/// does or the disk cannot read it, and only the first when it is not whole,
/// so a length nothing vouches for takes no room from the other copy.
fn read_copy(disk: &mut impl Disk, place: usize, start: Vec<u8>) -> Vec<u8> {
    let Some(len) = stored_len(&start) else {
        return Vec::new();
    };
    let mut copy = start;
    copy.resize(len.next_multiple_of(UNIT), 0);
    let rest = copy.get_mut(UNIT..).unwrap_or_default();
    let read = rest.is_empty() || disk.read(offset(place).saturating_add(UNIT as u64), rest);
    if !read {
        return Vec::new();
    }
    if whole(&copy).is_none() {
        copy.truncate(UNIT);
    }
    copy
}
