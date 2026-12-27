//! The free blocks of a volume, which the bitmap of each group says.
//!
//! Attack: `fuzz fs_v7_files`,
//! `libs/fs/src/v7/files/props.rs::a_file_map_is_what_was_put_in_it`

use alloc::boxed::Box;
use core::iter;

use super::super::groups::{GROUP, bitmap, bitmap_place};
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
    /// on. Those the bitmap gives as free and are not stay aside.
    fn allocate_in(&mut self, start: u64, from: u64, wanted: u32) -> Result<Option<Run>, Error> {
        for _ in 0..GROUP {
            let Some(found) = self.find_free(start, from, wanted)? else {
                break;
            };
            let len = self.count_first(found, true)?;
            if len != 0 {
                let first = found.first;
                let run = Run { first, len };
                self.take(run)?;
                return Ok(Some(run));
            }
            let len = self.count_first(found, false)?;
            self.set_aside(Run { len, ..found })?;
        }
        Ok(None)
    }

    /// How many of the first blocks of `run` are free, or are not.
    fn count_first(&mut self, run: Run, free: bool) -> Result<u32, Error> {
        let mut count = 0_u32;
        for block in run.first..run.first.saturating_add(run.len.into()) {
            if self.volume.is_free(block)? != free {
                break;
            }
            count = count.saturating_add(1);
        }
        Ok(count)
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

    /// The bitmap `number` with the blocks set aside in use too, or `None` when
    /// its group is known to be full or it is damaged.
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
        if let Some(freed) = self.freed.get(&number) {
            for (byte, freed) in taken.iter_mut().zip(freed.iter()) {
                *byte |= freed;
            }
        }
        Ok(Some(taken))
    }

    /// Takes the free blocks of `run`.
    fn take(&mut self, run: Run) -> Result<(), Error> {
        let number = bitmap(run.first);
        let mut used = zeros();
        self.volume.read(number, &mut used)?;
        change(&mut used, run, true)?;
        self.volume.put(number, &used)
    }

    /// Keeps `run` from being chosen before the next commit.
    fn set_aside(&mut self, run: Run) -> Result<(), Error> {
        let aside = self.freed.entry(bitmap(run.first));
        let aside = aside.or_insert_with(zeros);
        for block in run.first..run.first.saturating_add(run.len.into()) {
            let (at, bit) = bitmap_place(block);
            *aside.get_mut(at).ok_or(CORRUPT)? |= bit;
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
        self.set_aside(run)
    }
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
