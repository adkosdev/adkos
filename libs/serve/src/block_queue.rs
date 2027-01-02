//! One queue of requests to a disk, served by the disk drivers: the memory a
//! client lent it and the answer to each request.
//!
//! Attack: `fuzz serve_block_queue`

use alloc::vec::Vec;

use adkos_abi::Error;
use adkos_protocols::block_queue::{
    Description, Failure, LendRequest, ReadRequest, Request, TakeBackRequest, WriteRequest, on_lane,
};

use crate::block::{Disk, Identity, Page, SECTOR};

/// How many regions a queue keeps at once.
pub const REGIONS: usize = 2;
/// The most bytes of one region.
pub const MAX_REGION: u64 = 2 << 20;

/// Memory a client lent.
pub trait Region: Page {
    fn bytes(&self) -> u64;
}

/// The regions a client lent its queue, each at the place its number names.
#[derive(Debug)]
pub struct Queue<R> {
    regions: [Option<R>; REGIONS],
    /// Room for the sectors of the longest request so far.
    buffer: Vec<u8>,
    /// A durable write met a disk that failed to flush: the writes before it
    /// may be lost, which the next `flush` tells.
    lost: bool,
}

/// The answer to a request.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Answer {
    Described(Description),
    Identity(Identity),
    /// The client lends this memory: the driver maps it and hands it to
    /// [`Queue::lend`].
    Lend(u64),
    /// What was asked is done: a region taken back, or sectors read, written
    /// or on stable storage.
    Done,
    Failed(Failure),
    /// A method of a later level that this code does not serve.
    Unknown,
}

impl<R: Region> Default for Queue<R> {
    fn default() -> Self {
        Self {
            regions: [const { None }; REGIONS],
            buffer: Vec::new(),
            lost: false,
        }
    }
}

impl<R: Region> Queue<R> {
    /// Keeps `region` and returns the number that names it.
    ///
    /// # Errors
    ///
    /// `Refused` for a region too long, or with [`REGIONS`] kept.
    pub fn lend(&mut self, region: R) -> Result<u32, Failure> {
        let free = self
            .regions
            .iter_mut()
            .zip(0..)
            .find(|(at, _)| at.is_none());
        match free {
            Some((at, number)) if region.bytes() <= MAX_REGION => {
                *at = Some(region);
                Ok(number)
            }
            _ => Err(Failure::Refused),
        }
    }

    /// Answers `request`; `carried` says it came on the lane.
    pub fn answer(&mut self, disk: &mut impl Disk, carried: bool, request: Request) -> Answer {
        let done = match request {
            request if carried && !on_lane(request.method()) => Err(Failure::Refused),
            Request::Describe(_) => return Answer::Described(describe(disk)),
            Request::Identity(_) => {
                return disk
                    .identity()
                    .map_or(Answer::Failed(Failure::Failed), Answer::Identity);
            }
            Request::Lend(LendRequest { memory, .. }) => return Answer::Lend(memory.raw()),
            Request::TakeBack(TakeBackRequest { region, .. }) => self.take_back(region),
            Request::Read(read) => self.read(disk, &read),
            Request::Write(write) => self.write(disk, &write),
            Request::Flush(_) => flush(disk).and_then(|()| {
                let lost = core::mem::take(&mut self.lost);
                (!lost).then_some(()).ok_or(Failure::Failed)
            }),
            Request::Discard(_) | Request::Zero(_) => Err(Failure::Refused),
            _ => return Answer::Unknown,
        };
        done.map_or_else(Answer::Failed, |()| Answer::Done)
    }

    fn take_back(&mut self, number: u32) -> Result<(), Failure> {
        usize::try_from(number)
            .ok()
            .and_then(|number| self.regions.get_mut(number)?.take())
            .map(drop)
            .ok_or(Failure::Refused)
    }

    fn read(&mut self, disk: &mut impl Disk, read: &ReadRequest) -> Result<(), Failure> {
        let bytes = bytes(disk, (read.sector, read.count))?;
        let (region, offset) = place(&self.regions, (read.region, read.offset), bytes)?;
        if !matches!(read.copy, None | Some(0)) {
            return Err(Failure::Refused);
        }
        let data = room(&mut self.buffer, bytes)?;
        disk.transfer(false, read.sector, data)
            .map_err(|_| Failure::Failed)?;
        let given = region.write_bytes(offset, data) == data.len();
        given.then_some(()).ok_or(Failure::Failed)
    }

    fn write(&mut self, disk: &mut impl Disk, write: &WriteRequest) -> Result<(), Failure> {
        let bytes = bytes(disk, (write.sector, write.count))?;
        let (region, offset) = place(&self.regions, (write.region, write.offset), bytes)?;
        if write.stream != 0 {
            return Err(Failure::Refused);
        }
        let data = room(&mut self.buffer, bytes)?;
        if region.read_bytes(offset, data) != data.len() {
            return Err(Failure::Failed);
        }
        disk.transfer(true, write.sector, data)
            .map_err(|_| Failure::Failed)?;
        if !write.durable {
            return Ok(());
        }
        let flushed = flush(disk);
        self.lost |= flushed == Err(Failure::Failed);
        flushed
    }
}

/// The region `number` and where in it `bytes` from `offset` start, if all of
/// them lie there and it starts at a multiple of a sector.
fn place<R: Region>(
    regions: &[Option<R>; REGIONS],
    (number, offset): (u32, u64),
    bytes: usize,
) -> Result<(&R, usize), Failure> {
    let region = usize::try_from(number)
        .ok()
        .and_then(|number| regions.get(number)?.as_ref())
        .ok_or(Failure::Refused)?;
    let inside = offset
        .checked_add(bytes as u64)
        .is_some_and(|end| end <= region.bytes());
    usize::try_from(offset)
        .ok()
        .filter(|start| inside && start.is_multiple_of(SECTOR))
        .map(|start| (region, start))
        .ok_or(Failure::Refused)
}

/// The first `bytes` of `buffer`, made longer if it is too short.
fn room(buffer: &mut Vec<u8>, bytes: usize) -> Result<&mut [u8], Failure> {
    let missing = bytes.saturating_sub(buffer.len());
    buffer
        .try_reserve_exact(missing)
        .map_err(|_| Failure::Failed)?;
    buffer.resize(buffer.len().max(bytes), 0);
    buffer.get_mut(..bytes).ok_or(Failure::Failed)
}

/// What a client may ask of `disk` through one queue.
#[expect(
    clippy::cast_possible_truncation,
    reason = "a sector, a request and the regions are small"
)]
fn describe(disk: &impl Disk) -> Description {
    Description::default()
        .with_sector(SECTOR as u32)
        .with_sectors(disk.sectors())
        .with_best(disk.most() as u32)
        .with_most(disk.most() as u32)
        .with_in_flight(1)
        .with_regions(REGIONS as u16)
        .with_lent(MAX_REGION.saturating_mul(REGIONS as u64))
        .with_cached(disk.cached() != Some(false))
        .with_discards(1)
        .with_copies(1)
}

/// The bytes of `count` sectors from `sector`, if the disk has them and one
/// request may move them.
fn bytes(disk: &impl Disk, (sector, count): (u64, u32)) -> Result<usize, Failure> {
    let inside = sector
        .checked_add(u64::from(count))
        .is_some_and(|end| end <= disk.sectors());
    usize::try_from(count)
        .ok()
        .and_then(|count| count.checked_mul(SECTOR))
        .filter(|&bytes| inside && (1..=disk.most()).contains(&bytes))
        .ok_or(Failure::Refused)
}

fn flush(disk: &mut impl Disk) -> Result<(), Failure> {
    disk.flush().map_err(|error| match error {
        Error::AccessDenied => Failure::Unsure,
        _ => Failure::Failed,
    })
}
