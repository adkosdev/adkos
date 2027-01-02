//! The parts of a disk that `files` reaches: the data partition, which holds
//! the volume, and the staging partition, which it serves to `users`. Each is
//! a window of its own, so neither reaches the other nor the slots that boot.
//!
//! Attack: `mutants user/src/disk_parts.rs`

use alloc::rc::Rc;
use alloc::vec::Vec;
use core::fmt::Write;

use adkos_gpt::{BLOCK, DATA, Partition, STAGING, TABLE_BUFFER, Table};
use adkos_serve::block::Window;
use adkos_vault::header::disk;

use crate::block::{MAX_SECTORS, SECTOR};
use crate::volume_mount::{Part, System};
use crate::{Error, Text};

mod erasing;

pub use erasing::{contents, erase};

const BLOCK_BYTES: u64 = BLOCK as u64;
const _: () = assert!(BLOCK == SECTOR);
const _: () = assert!(disk::UNIT.is_multiple_of(BLOCK));
/// The bytes that every driver moves in one transfer.
const PIECE: usize = MAX_SECTORS * BLOCK;

/// The driver of a whole disk.
pub trait Driver {
    /// The most bytes one `transfer` moves: whole sectors, [`MAX_SECTORS`] at
    /// least.
    fn most(&self) -> usize {
        PIECE
    }

    /// Moves whole sectors, one at least and no more than `most`, from
    /// `sector` on, and says whether it could.
    fn transfer(&self, write: bool, sector: u64, data: &mut [u8]) -> bool;
    /// Puts every write answered so far on stable storage.
    fn flush(&self) -> bool;
}

impl<D: Driver> Driver for &D {
    fn most(&self) -> usize {
        (**self).most()
    }

    fn transfer(&self, write: bool, sector: u64, data: &mut [u8]) -> bool {
        (**self).transfer(write, sector, data)
    }

    fn flush(&self) -> bool {
        (**self).flush()
    }
}

/// The part of a disk `files` uses: the whole disk, or the data partition of
/// an installed one. Blocks count from `start`, and none at or past `len` is
/// reached.
#[derive(Debug)]
pub struct Span<C> {
    client: Rc<C>,
    start: u64,
    len: u64,
}

/// The staging partition of an installed disk, which `files` serves to
/// `users` alone as a disk of its own ([installer](../../docs/installer.md#staging)).
pub type Staging<C> = Window<Shared<C>>;

/// A disk's driver as the block protocol serves it, shared with the volume on
/// the same disk.
#[derive(Debug)]
pub struct Shared<C> {
    client: Rc<C>,
    sectors: u64,
}

/// What `files` uses of the disk of `sectors` that `client` drives, once a
/// trial base slot is confirmed: its data partition, when its GPT
/// ([installer](../../docs/installer.md)) has exactly one and no other
/// partition overlaps it, with its staging partition, on the same terms; the
/// whole disk otherwise. `token` names the slot that booted.
pub fn split<C: Driver>(
    client: C,
    sectors: u64,
    token: u64,
    system: &impl System,
) -> (Span<C>, Option<Staging<C>>) {
    let mut whole = Span::whole(client, sectors);
    let mut buffer = alloc::vec![0; TABLE_BUFFER];
    let Some(mut table) = Table::load(&mut whole, &mut buffer) else {
        return (whole, None);
    };
    confirm(&mut table, &mut whole, token, system);
    let Some(data) = table.sole(DATA) else {
        return (whole, None);
    };
    let staging = table.sole(STAGING).map(|staging| Window {
        disk: Shared {
            client: Rc::clone(&whole.client),
            sectors,
        },
        first: staging.first,
        sectors: blocks(staging),
    });
    let span = Span {
        start: data.first,
        len: blocks(data),
        ..whole
    };
    (span, staging)
}

/// How many blocks `partition` spans.
const fn blocks(partition: Partition) -> u64 {
    partition
        .last
        .saturating_sub(partition.first)
        .saturating_add(1)
}

/// Confirms the slot on trial that booted with `token`, if there is one, and
/// says how it went.
fn confirm<C: Driver>(
    table: &mut Table<'_>,
    whole: &mut Span<C>,
    token: u64,
    system: &impl System,
) {
    let Some((index, attributes)) = table.confirmation(token) else {
        return;
    };
    let mut line = Text::<64>::new();
    let confirmed = table.set(whole, index, attributes)
        && whole.client.flush()
        && write!(line, "files confirmed base slot {index}").is_ok();
    system.say(if confirmed {
        line.as_bytes()
    } else {
        b"files cannot confirm the base slot"
    });
}

impl<C: Driver> Span<C> {
    /// The whole disk of `sectors` that `client` drives.
    fn whole(client: C, sectors: u64) -> Self {
        Self {
            client: Rc::new(client),
            start: 0,
            len: sectors,
        }
    }

    /// The `len` blocks from `start` on, less those past the end of this span.
    fn within(&self, start: u64, len: u64) -> Self {
        Self {
            client: Rc::clone(&self.client),
            start: self.start.saturating_add(start),
            len: len.min(self.len.saturating_sub(start)),
        }
    }

    /// Where the `bytes` from `block` on lie on the disk, when all of them
    /// are inside.
    fn place(&self, block: u64, bytes: usize) -> Option<u64> {
        let end = block.checked_add((bytes / BLOCK) as u64)?;
        if end > self.len {
            return None;
        }
        self.start.checked_add(end)?;
        self.start.checked_add(block)
    }

    /// Reads whole blocks from `block` on, in as many transfers as it takes.
    fn read_from(&self, block: u64, data: &mut [u8]) -> bool {
        self.place(block, data.len()).is_some_and(|first| {
            let most = self.client.most();
            data.chunks_mut(most)
                .zip((first..).step_by(most / BLOCK))
                .all(|(piece, at)| self.client.transfer(false, at, piece))
        })
    }

    /// Writes whole blocks from `block` on, in as many transfers as it takes.
    fn write_from(&self, block: u64, data: &[u8]) -> bool {
        self.place(block, data.len()).is_some_and(|first| {
            let most = self.client.most();
            let mut copy = Vec::with_capacity(most.min(data.len()));
            data.chunks(most)
                .zip((first..).step_by(most / BLOCK))
                .all(|(piece, at)| {
                    copy.clear();
                    copy.extend_from_slice(piece);
                    self.client.transfer(true, at, &mut copy)
                })
        })
    }
}

impl<C: Driver> Part for Span<C> {
    fn bytes(&self) -> u64 {
        self.len.saturating_mul(BLOCK_BYTES)
    }
}

/// The header's copies go through whole blocks, as [`disk::UNIT`] is.
impl<C: Driver> disk::Disk for Span<C> {
    fn read(&mut self, offset: u64, data: &mut [u8]) -> bool {
        self.read_from(offset / BLOCK_BYTES, data)
    }

    fn write(&mut self, offset: u64, data: &[u8]) -> bool {
        self.write_from(offset / BLOCK_BYTES, data)
    }

    fn flush(&mut self) -> bool {
        self.client.flush()
    }
}

impl<C: Driver> adkos_gpt::Disk for Span<C> {
    fn read(&mut self, block: u64, data: &mut [u8]) -> bool {
        self.read_from(block, data)
    }

    fn write(&mut self, block: u64, data: &[u8]) -> bool {
        self.write_from(block, data)
    }

    fn flush(&mut self) -> bool {
        self.client.flush()
    }

    fn last_block(&self) -> u64 {
        self.len.saturating_sub(1)
    }
}

impl<C: Driver> adkos_serve::block::Disk for Shared<C> {
    fn sectors(&self) -> u64 {
        self.sectors
    }

    fn transfer(&mut self, write: bool, sector: u64, data: &mut [u8]) -> Result<(), Error> {
        answered(self.client.transfer(write, sector, data))
    }

    fn flush(&mut self) -> Result<(), Error> {
        answered(self.client.flush())
    }
}

fn answered(done: bool) -> Result<(), Error> {
    done.then_some(()).ok_or(Error::PeerClosed)
}

#[cfg(test)]
mod tests;
