//! A disk over the `block_queue` protocol, for a client of its driver:
//! sectors go through memory lent once, one request at a time.
//!
//! Attack: `user/src/block_queue.rs::a_disk_this_client_cannot_use_is_refused`

use core::cell::Cell;

use adkos_protocols::block_queue::{
    DescribeRequest, DescribeResponse, Description, Failure, FlushRequest, FlushResponse,
    LendRequest, LendResponse, ReadRequest, ReadResponse, Request, SINCE, WriteRequest,
    WriteResponse,
};
use adkos_wire::{Handle, MAX_MESSAGE, Wire};

use super::{
    Error, Shared,
    block::{MAX_BYTES, MAX_TRANSFER, SECTOR},
    lane::{Lane, MESSAGE},
    protocol::{self, patience},
};

type Fault = protocol::Fault<Failure>;

/// One queue of a disk, with memory for the largest request it makes.
#[derive(Debug)]
pub struct Client {
    channel: u64,
    lane: Lane,
    memory: Shared,
    region: u32,
    sectors: u64,
    /// The bytes of `memory`, the most one request moves.
    most: usize,
    /// A `flush` failed, so writes of any holder of this client may be lost:
    /// it takes no more.
    lost: Cell<bool>,
}

impl Client {
    /// Opens the queue that the disk driver on `channel` serves.
    ///
    /// # Errors
    ///
    /// Those of the channel, `WrongObject` for a disk this client cannot use, and
    /// `NoMemory` for a driver that refuses memory its description allows, as
    /// it has none left to map it.
    pub fn open(channel: u64) -> Result<Self, Error> {
        let lane = Lane::open(channel)?;
        let (mut reply, mut slot) = ([0; MAX_MESSAGE], 0);
        let describe = Request::Describe(DescribeRequest::default());
        let answer: DescribeResponse = ask(channel, describe, (&mut reply, &mut slot))
            .map_err(|fault| reason(&fault, Error::WrongObject))?;
        let (sectors, most) = usable(&answer.description).ok_or(Error::WrongObject)?;
        let (handle, memory) = Shared::create(most as u64)?;
        let lend = Request::Lend(LendRequest::default().with_memory(Handle::new(handle)));
        let answer: LendResponse = ask(channel, lend, (&mut reply, &mut slot))
            .map_err(|fault| reason(&fault, Error::NoMemory))?;
        Ok(Self {
            channel,
            lane,
            memory,
            region: answer.region,
            sectors,
            most,
            lost: Cell::new(false),
        })
    }

    #[must_use]
    pub const fn sectors(&self) -> u64 {
        self.sectors
    }

    fn call<T: for<'b> Wire<'b>>(&self, request: Request) -> bool {
        let mut reply = [0; MESSAGE];
        let answer: Result<T, Fault> = protocol::ask_lane(
            (&self.lane, self.channel),
            patience::DISK,
            |call, bytes, handles| request.encode(call, SINCE, bytes, handles),
            &mut reply,
            SINCE,
            Failure::from_value,
        );
        answer.is_ok()
    }
}

impl crate::disk_parts::Driver for Client {
    fn most(&self) -> usize {
        self.most
    }

    fn transfer(&self, write: bool, sector: u64, data: &mut [u8]) -> bool {
        let Ok(count) = u32::try_from(data.len() / SECTOR) else {
            return false;
        };
        if data.len() > self.most || !data.len().is_multiple_of(SECTOR) {
            return false;
        }
        if write {
            let request = WriteRequest::default()
                .with_region(self.region)
                .with_sector(sector)
                .with_count(count);
            return !self.lost.get()
                && self.lane.fill(&self.memory, data)
                && self.call::<WriteResponse>(Request::Write(request));
        }
        let request = ReadRequest::default()
            .with_region(self.region)
            .with_sector(sector)
            .with_count(count);
        self.call::<ReadResponse>(Request::Read(request))
            && self.memory.read_bytes(0, data) == data.len()
    }

    fn flush(&self) -> bool {
        let flushed =
            !self.lost.get() && self.call::<FlushResponse>(Request::Flush(FlushRequest::default()));
        self.lost.set(!flushed);
        flushed
    }
}

/// Asks on the channel, for what does not travel on the lane.
fn ask<'b, T: Wire<'b>>(
    channel: u64,
    request: Request,
    (reply, slot): (&'b mut [u8; MAX_MESSAGE], &'b mut u64),
) -> Result<T, Fault> {
    protocol::ask(
        channel,
        patience::DISK,
        |call, bytes, handles| request.encode(call, SINCE, bytes, handles),
        (reply, slot),
        SINCE,
        Failure::from_value,
    )
}

/// Why there is no queue after `fault`, which is `refused` if the driver
/// refused what was asked.
const fn reason(fault: &Fault, refused: Error) -> Error {
    match fault {
        Fault::Channel(error) => *error,
        Fault::Failed(Failure::Refused) => refused,
        _ => Error::WrongObject,
    }
}

/// The sectors of a disk this client can use and the most bytes it moves at
/// once, in whole pages: the sectors are of [`SECTOR`] bytes, at least one, and
/// the queue has room for a region of that many bytes.
fn usable(disk: &Description) -> Option<(u64, usize)> {
    let most = (disk.most as usize).min(MAX_TRANSFER);
    let most = (most / MAX_BYTES).saturating_mul(MAX_BYTES);
    let fits = disk.sector as usize == SECTOR
        && most >= MAX_BYTES
        && disk.in_flight > 0
        && disk.regions > 0
        && disk.lent >= most as u64
        && disk.sectors.checked_mul(SECTOR as u64).is_some();
    (fits && disk.sectors > 0).then_some((disk.sectors, most))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PAGE;

    #[test]
    fn a_disk_this_client_cannot_use_is_refused() {
        let disk = Description::default()
            .with_sector(512)
            .with_sectors(9)
            .with_most(4096)
            .with_in_flight(1)
            .with_regions(1)
            .with_lent(PAGE);
        for (most, used) in [
            (4096, 4096),
            (8191, 4096),
            (8192, 8192),
            (32 << 10, 32 << 10),
            (u32::MAX, MAX_TRANSFER),
        ] {
            let disk = disk.with_most(most).with_lent(u64::from(most));
            assert_eq!(usable(&disk), Some((9, used)), "{most}");
        }
        for refused in [
            Description::default(),
            disk.with_sector(4096),
            disk.with_sectors(0),
            disk.with_sectors(1 << 55),
            disk.with_sectors(u64::MAX),
            disk.with_most(4095),
            disk.with_in_flight(0),
            disk.with_regions(0),
            disk.with_lent(PAGE - 1),
            disk.with_most(8192).with_lent(8191),
        ] {
            assert_eq!(usable(&refused), None, "{refused:?}");
        }
    }
    #[test]
    fn a_driver_without_room_for_the_memory_is_no_empty_disk() {
        let of = |fault| reason(&fault, Error::NoMemory);
        assert_eq!(of(Fault::Failed(Failure::Refused)), Error::NoMemory);
        assert_eq!(of(Fault::Failed(Failure::Failed)), Error::WrongObject);
        assert_eq!(of(Fault::Status(1)), Error::WrongObject);
        assert_eq!(of(Fault::Channel(Error::TimedOut)), Error::TimedOut);
    }
}
