//! A run of `block_queue` requests built by the IDL's generated code, answered
//! by the drivers' shared code over a disk in memory and regions lent and taken
//! back. Nothing may change but what an accepted request moves, and every
//! request that fits the description must be accepted.
#![no_main]

use std::cell::RefCell;

use adkos_abi::Error;
use adkos_protocols::block_queue::{Failure, Request, SINCE, on_lane};
use adkos_serve::block::{Disk, MAX_BYTES, MAX_TRANSFER, Page, SECTOR};
use adkos_serve::block_queue::{Answer, Queue, REGIONS, Region};
use adkos_wire::arbitrary::{Arbitrary, Source};
use libfuzzer_sys::fuzz_target;

struct Memory {
    bytes: Vec<u8>,
    broken: bool,
    most: usize,
}

impl Disk for Memory {
    fn sectors(&self) -> u64 {
        (self.bytes.len() / SECTOR) as u64
    }

    fn most(&self) -> usize {
        self.most
    }

    fn transfer(&mut self, write: bool, sector: u64, data: &mut [u8]) -> Result<(), Error> {
        assert!(!data.is_empty() && data.len() % SECTOR == 0 && data.len() <= self.most);
        let at = usize::try_from(sector).expect("a sector inside the disk") * SECTOR;
        let stored = &mut self.bytes[at..at + data.len()];
        if self.broken {
            return Err(Error::BadCall);
        }
        if write {
            stored.copy_from_slice(data);
        } else {
            data.copy_from_slice(stored);
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Error> {
        if self.broken {
            Err(Error::BadCall)
        } else {
            Ok(())
        }
    }
}

struct Lent<'a>(&'a RefCell<Vec<u8>>);

impl Page for Lent<'_> {
    fn read_bytes(&self, offset: usize, out: &mut [u8]) -> usize {
        out.copy_from_slice(&self.0.borrow()[offset..offset + out.len()]);
        out.len()
    }

    fn write_bytes(&self, offset: usize, bytes: &[u8]) -> usize {
        self.0.borrow_mut()[offset..offset + bytes.len()].copy_from_slice(bytes);
        bytes.len()
    }
}

impl Region for Lent<'_> {
    fn bytes(&self) -> u64 {
        self.0.borrow().len() as u64
    }
}

/// The places in the region and the disk of a request that fits both.
fn moved(
    kept: &[Option<usize>],
    regions: &[RefCell<Vec<u8>>],
    (disk, most): (usize, usize),
    (region, offset, sector, count): (u32, u64, u64, u32),
) -> Option<(usize, usize, usize, usize)> {
    let region = (*kept.get(usize::try_from(region).ok()?)?)?;
    let bytes = usize::try_from(count).ok()?.checked_mul(SECTOR)?;
    let from = usize::try_from(offset).ok()?;
    let at = usize::try_from(sector).ok()?.checked_mul(SECTOR)?;
    let fits = (1..=most).contains(&bytes)
        && from % SECTOR == 0
        && from.checked_add(bytes)? <= regions[region].borrow().len()
        && at.checked_add(bytes)? <= disk;
    fits.then_some((region, from, at, bytes))
}

/// A request near what fits, which one drawn whole almost never is.
fn near(request: Request, source: &mut Source<'_>) -> Request {
    if source.below(4) == 0 {
        return request;
    }
    let region = source.below(REGIONS + 1) as u32;
    let offset = (source.below(40) * SECTOR / 2) as u64;
    let (sector, count) = (source.below(98) as u64, source.below(70) as u32);
    match request {
        Request::Read(read) => Request::Read(
            read.with_region(region)
                .with_offset(offset)
                .with_sector(sector)
                .with_count(count),
        ),
        Request::Write(write) => Request::Write(
            write
                .with_region(region)
                .with_offset(offset)
                .with_sector(sector)
                .with_count(count)
                .with_stream(source.below(2) as u16),
        ),
        Request::TakeBack(back) => Request::TakeBack(back.with_region(region)),
        other => other,
    }
}

fuzz_target!(|data: &[u8]| {
    let mut source = Source::new(data);
    let mut disk = Memory {
        bytes: vec![0; source.below(97) * SECTOR],
        broken: source.below(16) == 0,
        most: [MAX_BYTES, 2 * MAX_BYTES, MAX_TRANSFER][source.below(3)],
    };
    let regions: Vec<_> = (0..4_u8)
        .map(|index| RefCell::new(vec![index + 1; source.below(80) * SECTOR]))
        .collect();
    let mut queue = Queue::default();
    let mut kept = [None; REGIONS];
    while !source.is_empty() {
        let carried = source.below(4) != 0;
        let drawn = Request::arbitrary(&mut source, SINCE);
        let request = near(drawn, &mut source);
        let (mut stored, mut held): (Vec<u8>, Vec<Vec<u8>>) = (
            disk.bytes.clone(),
            regions
                .iter()
                .map(|region| region.borrow().clone())
                .collect(),
        );
        let size = stored.len();
        let answer = queue.answer(&mut disk, carried, request);
        let fits = |place| moved(&kept, &regions, (size, disk.most), place);
        let expected = match request {
            _ if carried && !on_lane(request.method()) => Err(Failure::Refused),
            Request::Lend(lend) => {
                assert_eq!(answer, Answer::Lend(lend.memory.raw()));
                let region = source.below(regions.len());
                let number = queue.lend(Lent(&regions[region]));
                let free = kept.iter().position(Option::is_none);
                assert_eq!(number.ok(), free.map(|free| free as u32));
                if let Some(free) = free {
                    kept[free] = Some(region);
                }
                continue;
            }
            Request::Describe(_) => {
                let Answer::Described(told) = answer else {
                    panic!("{answer:?}");
                };
                assert_eq!(told.sectors, (size / SECTOR) as u64);
                continue;
            }
            Request::Identity(_) => Err(Failure::Failed),
            Request::TakeBack(back) => usize::try_from(back.region)
                .ok()
                .and_then(|region| kept.get_mut(region)?.take())
                .map(drop)
                .ok_or(Failure::Refused),
            Request::Read(read) => {
                match fits((read.region, read.offset, read.sector, read.count)) {
                    Some(_) if !matches!(read.copy, None | Some(0)) => Err(Failure::Refused),
                    Some(_) if disk.broken => Err(Failure::Failed),
                    Some((region, from, at, bytes)) => {
                        held[region][from..from + bytes].copy_from_slice(&stored[at..at + bytes]);
                        Ok(())
                    }
                    None => Err(Failure::Refused),
                }
            }
            Request::Write(write) => {
                match fits((write.region, write.offset, write.sector, write.count)) {
                    Some(_) if write.stream != 0 => Err(Failure::Refused),
                    Some(_) if disk.broken => Err(Failure::Failed),
                    Some((region, from, at, bytes)) => {
                        stored[at..at + bytes].copy_from_slice(&held[region][from..from + bytes]);
                        Ok(())
                    }
                    None => Err(Failure::Refused),
                }
            }
            Request::Flush(_) if disk.broken => Err(Failure::Failed),
            Request::Flush(_) => Ok(()),
            _ => Err(Failure::Refused),
        };
        assert_eq!(
            answer,
            expected.map_or_else(Answer::Failed, |()| Answer::Done),
            "{request:?}"
        );
        assert_eq!(disk.bytes, stored);
        assert!(
            regions
                .iter()
                .zip(&held)
                .all(|(region, held)| *region.borrow() == *held)
        );
    }
});
