//! The free blocks of a volume, which the bitmap of each group says.
//!
//! Attack: `fuzz fs_v7_files`,
//! `libs/fs/src/v7/files/props.rs::a_file_map_is_what_was_put_in_it`

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::iter;

use super::super::groups::{ARITY, GROUP, bitmap, bitmap_place, mark_used};
use super::super::volume::{Device, Error};
use super::super::{Block, Refused, zeros};
use super::Files;

const CORRUPT: Error = Error::Refused(Refused::Corrupt);

/// Blocks that follow each other on the disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Run {
    pub first: u64,
    pub len: u32,
}

impl<D: Device> Files<D> {
    /// Takes the first `wanted` free blocks that follow each other at or after
    /// `near`, in its group or in the first one after it with a free block. It
    /// gives fewer when no place of that group has so many. A group whose bitmap
    /// is damaged gives none, nor do blocks whose tags are.
    ///
    /// # Errors
    ///
    /// [`Error::Full`] when no block is free.
    pub(super) fn allocate(&mut self, near: u64, wanted: u32) -> Result<Run, Error> {
        let blocks = self.volume.superblock()?.space.blocks();
        let (first, from) = (near / GROUP, near % GROUP);
        let all = 0..blocks.div_ceil(GROUP);
        let others = (first.saturating_add(1)..all.end).chain(all);
        let groups = others.map(|group| (group, 0));
        for (group, from) in iter::once((first, from)).chain(groups) {
            let start = group.saturating_mul(GROUP);
            if let Some(run) = self.allocate_in(start, from, wanted)? {
                return Ok(run);
            }
        }
        Err(Error::Full)
    }

    /// Takes blocks of the group that starts at `start`, from its block `from`
    /// on.
    fn allocate_in(&mut self, start: u64, from: u64, wanted: u32) -> Result<Option<Run>, Error> {
        for _ in 0..GROUP {
            let Some(found) = self.find_free(start, from, wanted)? else {
                break;
            };
            let first = found.first;
            let len = self.count_free(found)?;
            if len != 0 {
                let run = Run { first, len };
                match self.take(run) {
                    Err(Error::Refused(_)) => continue,
                    taken => return taken.map(|()| Some(run)),
                }
            }
            self.pass_over(first)?;
        }
        Ok(None)
    }

    /// How many of the first blocks of `run` are free, as their tags say.
    fn count_free(&mut self, run: Run) -> Result<u32, Error> {
        let mut count = 0_u32;
        for block in run.first..run.first.saturating_add(run.len.into()) {
            match self.volume.is_free(block) {
                Ok(true) => count = count.saturating_add(1),
                Ok(false) | Err(Error::Refused(_)) => break,
                Err(error) => return Err(error),
            }
        }
        Ok(count)
    }

    /// Keeps the block `first`, which cannot be taken, from being chosen again.
    /// When its leaf of tags is damaged, neither are those after it there.
    fn pass_over(&mut self, first: u64) -> Result<(), Error> {
        let next = first.saturating_add(1);
        let end = match self.volume.is_free(first) {
            Err(Error::Refused(_)) => next.next_multiple_of(ARITY),
            is_free => is_free.map(|_| next)?,
        };
        let unusable = self.unusable.entry(bitmap(first)).or_insert_with(zeros);
        for block in first..end {
            mark_used(unusable, block);
        }
        Ok(())
    }

    /// The free blocks to take in the group that starts at `start`, as its bitmap
    /// has them.
    fn find_free(&mut self, start: u64, from: u64, wanted: u32) -> Result<Option<Run>, Error> {
        let number = bitmap(start);
        let Some(taken) = self.taken(number)? else {
            return Ok(None);
        };
        let Some((place, len)) = free_run(&taken, from, wanted) else {
            if from == 0 {
                self.full.insert(number);
            }
            return Ok(None);
        };
        let first = start.saturating_add(place);
        Ok(Some(Run { first, len }))
    }

    /// Whether `count` blocks are free besides those set aside.
    pub(super) fn has_free(&mut self, count: usize) -> Result<bool, Error> {
        let mut left = count as u64;
        let blocks = self.volume.superblock()?.space.blocks();
        for group in 0..blocks.div_ceil(GROUP) {
            if left == 0 {
                break;
            }
            let number = bitmap(group.saturating_mul(GROUP));
            let Some(taken) = self.taken(number)? else {
                continue;
            };
            let free = free_runs(&taken).into_iter().map(|(_, len)| len);
            match free.sum() {
                0 => drop(self.full.insert(number)),
                free => left = left.saturating_sub(free),
            }
        }
        Ok(left == 0)
    }

    /// The bitmap `number` with the blocks set aside or unusable in use too, or
    /// `None` when its group is known to be full or it is damaged.
    fn taken(&mut self, number: u64) -> Result<Option<Box<Block>>, Error> {
        if self.full.contains(&number) {
            return Ok(None);
        }
        let mut taken = zeros();
        match self.volume.read(number, &mut taken) {
            Err(Error::Refused(_)) => {
                self.full.insert(number);
                return Ok(None);
            }
            read => read?,
        }
        for others in [&self.freed, &self.unusable] {
            let others = others.get(&number).into_iter().flat_map(|bits| bits.iter());
            for (byte, others) in taken.iter_mut().zip(others) {
                *byte |= others;
            }
        }
        Ok(Some(taken))
    }

    /// Takes the free blocks of `run`.
    pub(super) fn take(&mut self, run: Run) -> Result<(), Error> {
        self.has_taken = true;
        let number = bitmap(run.first);
        let mut used = zeros();
        self.volume.read(number, &mut used)?;
        change(&mut used, run, true)?;
        self.volume.put(number, &used)
    }

    /// Keeps `run` from being chosen before the next block commit.
    pub(super) fn set_aside(&mut self, run: Run) {
        let aside = self.freed.entry(bitmap(run.first));
        let aside = aside.or_insert_with(zeros);
        for block in run.first..run.first.saturating_add(run.len.into()) {
            mark_used(aside, block);
        }
    }

    /// Makes the volume as large as its header says, and says whether it grew.
    ///
    /// # Errors
    ///
    /// Those of [`Volume::grow`](super::super::volume::Volume::grow).
    pub fn grow(&mut self) -> Result<bool, Error> {
        self.finish()?;
        self.commit_blocks()?;
        self.full.clear();
        self.volume.grow()
    }

    /// Tells the disk which blocks are free in one of the groups where some were
    /// freed since the mount, so that it can erase them, and says whether there
    /// are more groups. It is for when the disk has little to do.
    ///
    /// # Errors
    ///
    /// Those of [`Volume::discard`](super::super::volume::Volume::discard).
    pub fn discard_some(&mut self) -> Result<bool, Error> {
        self.finish()?;
        self.commit_blocks()?;
        if let Some(number) = self.to_discard.first().copied() {
            let done = self.discard_group(number);
            if done != Err(Error::Device) {
                self.to_discard.remove(&number);
            }
            done?;
        }
        Ok(!self.to_discard.is_empty())
    }

    /// Tells the disk which blocks are free in the group of the bitmap `number`.
    fn discard_group(&mut self, number: u64) -> Result<(), Error> {
        let mut used = zeros();
        self.volume.read(number, &mut used)?;
        let start = number.saturating_sub(number % GROUP);
        for leaf in 0..GROUP / ARITY {
            let first = start.saturating_add(leaf.saturating_mul(ARITY));
            self.pass_over_used(&mut used, first)?;
        }
        for (place, len) in free_runs(&used) {
            self.volume.discard(start.saturating_add(place), len)?;
        }
        Ok(())
    }

    /// Marks in the bitmap `used` the blocks that their tags do not show to be
    /// free, of those from `first` on that share a leaf of tags.
    fn pass_over_used(&mut self, used: &mut Block, first: u64) -> Result<(), Error> {
        let leaf = first..first.saturating_add(ARITY);
        for block in leaf.clone() {
            if is_used(used, block) {
                continue;
            }
            match self.volume.is_free(block) {
                Ok(true) => {}
                Ok(false) => mark_used(used, block),
                Err(Error::Refused(_)) => {
                    leaf.clone().for_each(|block| mark_used(used, block));
                    return Ok(());
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    /// Frees blocks that hold data, for the commits after the next one.
    pub(super) fn release(&mut self, run: Run) -> Result<(), Error> {
        let number = bitmap(run.first);
        let end = run.first.checked_add(u64::from(run.len)).ok_or(CORRUPT)?;
        let mut used = zeros();
        self.volume.read(number, &mut used)?;
        change(&mut used, run, false)?;
        self.volume.put(number, &used)?;
        for block in run.first..end {
            self.volume.free(block)?;
        }
        self.set_aside(run);
        Ok(())
    }
}

/// The runs of free blocks of a group whose bitmap is `used`, as their first
/// place and how many.
fn free_runs(used: &Block) -> Vec<(u64, u64)> {
    let mut runs: Vec<(u64, u64)> = Vec::new();
    for place in (0..GROUP).filter(|place| !is_used(used, *place)) {
        match runs.last_mut() {
            Some((first, len)) if first.checked_add(*len) == Some(place) => {
                *len = len.saturating_add(1);
            }
            _ => runs.push((place, 1)),
        }
    }
    runs
}

/// The first `wanted` bits of `used` at or after `from` that follow each other
/// and are 0, or else the most there are, as their place and how many.
fn free_run(used: &Block, from: u64, wanted: u32) -> Option<(u64, u32)> {
    let mut best = (0, 0);
    let mut run = (from, 0_u32);
    for place in from..GROUP {
        if is_used(used, place) {
            run = (place.saturating_add(1), 0);
            continue;
        }
        run.1 = run.1.saturating_add(1);
        if run.1 > best.1 {
            best = run;
        }
        if best.1 >= wanted {
            break;
        }
    }
    (best.1 != 0).then_some(best)
}

fn is_used(bitmap: &Block, place: u64) -> bool {
    let (byte, bit) = bitmap_place(place);
    let byte = bitmap.get(byte).copied().unwrap_or(u8::MAX);
    byte & bit != 0
}

/// Sets the bits of `run` to `used`, or refuses when one of them is so already.
fn change(bitmap: &mut Block, run: Run, used: bool) -> Result<(), Error> {
    for block in run.first..run.first.saturating_add(u64::from(run.len)) {
        let (at, bit) = bitmap_place(block);
        let byte = bitmap
            .get_mut(at)
            .filter(|byte| (**byte & bit != 0) != used)
            .ok_or(CORRUPT)?;
        *byte ^= bit;
    }
    Ok(())
}
