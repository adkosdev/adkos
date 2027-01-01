//! A block call at `MAX_BYTES`, at ten times it and at the largest count
//! its message carries ([docs/limits.md](../../../docs/limits.md#storage)):
//! up to the limit it moves the data, past it it is refused before the
//! disk is touched, and the disk serves the next call.

#![allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    reason = "a test disk and page on buffers the test sizes itself"
)]

use core::cell::RefCell;

use adkos_abi::Error;
use adkos_protocols::block::{
    self, Failure, MAX_SECTORS, ReadRequest, Request, SECTOR, WriteRequest,
};
use adkos_serve::block::{Answer, Disk, MAX_BYTES, Page, answer};

/// A disk in memory that counts the transfers it was asked for.
struct Memory {
    bytes: Vec<u8>,
    transfers: usize,
}

impl Disk for Memory {
    fn sectors(&self) -> u64 {
        (self.bytes.len() / SECTOR) as u64
    }

    fn transfer(&mut self, write: bool, sector: u64, data: &mut [u8]) -> Result<(), Error> {
        self.transfers += 1;
        let at = usize::try_from(sector).map_err(|_| Error::BadCall)? * SECTOR;
        let stored = self
            .bytes
            .get_mut(at..at + data.len())
            .ok_or(Error::BadCall)?;
        if write {
            stored.copy_from_slice(data);
        } else {
            data.copy_from_slice(stored);
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Error> {
        Ok(())
    }
}

/// The page a client lends, as large as `MAX_BYTES`.
struct Lent(RefCell<Vec<u8>>);

impl Page for Lent {
    fn read_bytes(&self, offset: usize, out: &mut [u8]) -> usize {
        let page = self.0.borrow();
        let len = out.len().min(page.len().saturating_sub(offset));
        out[..len].copy_from_slice(&page[offset..][..len]);
        len
    }

    fn write_bytes(&self, offset: usize, bytes: &[u8]) -> usize {
        let mut page = self.0.borrow_mut();
        let len = bytes.len().min(page.len().saturating_sub(offset));
        page[offset..][..len].copy_from_slice(&bytes[..len]);
        len
    }
}

fn read(sector: u64, count: u8) -> Request<'static> {
    Request::Read(ReadRequest::default().with_sector(sector).with_count(count))
}

fn write(sector: u64, count: u8) -> Request<'static> {
    Request::Write(
        WriteRequest::default()
            .with_sector(sector)
            .with_count(count),
    )
}

#[test]
fn a_block_call_moves_up_to_max_bytes_and_refuses_more() {
    let sectors = 64 * (MAX_BYTES / SECTOR);
    let mut disk = Memory {
        bytes: vec![0; sectors * SECTOR],
        transfers: 0,
    };
    let page = Lent(RefCell::new((0..MAX_BYTES).map(|at| at as u8).collect()));
    let mut data = [0; MAX_BYTES];
    let most = 8;
    assert_eq!(MAX_SECTORS, usize::from(most));
    assert_eq!(
        answer(&mut disk, Some(&page), true, write(0, most), &mut data),
        Answer::Written
    );
    page.0.borrow_mut().fill(0);
    assert_eq!(
        answer(&mut disk, Some(&page), true, read(0, most), &mut data),
        Answer::Read(&[])
    );
    assert!(
        page.0
            .borrow()
            .iter()
            .enumerate()
            .all(|(at, &byte)| byte == at as u8)
    );
    let refused = Answer::Failed(Failure::Refused);
    let before = disk.transfers;
    let ten_times = most.saturating_mul(10);
    for count in [most + 1, ten_times, u8::MAX] {
        for request in [read(0, count), write(0, count)] {
            assert_eq!(
                answer(&mut disk, Some(&page), true, request, &mut data),
                refused,
                "{count}"
            );
        }
    }
    let last = sectors as u64 - u64::from(most);
    for sector in [u64::MAX, u64::MAX - u64::from(most) + 1, last + 1] {
        assert_eq!(
            answer(&mut disk, Some(&page), true, read(sector, most), &mut data),
            refused
        );
    }
    assert_eq!(
        answer(&mut disk, None::<&Lent>, true, read(0, most), &mut data),
        refused
    );
    assert_eq!(disk.transfers, before);
    let flush = Request::Flush(block::FlushRequest::default());
    assert_eq!(
        answer(&mut disk, Some(&page), true, flush, &mut data),
        Answer::Flushed
    );
    assert_eq!(
        answer(&mut disk, Some(&page), true, read(last, most), &mut data),
        Answer::Read(&[])
    );
}
