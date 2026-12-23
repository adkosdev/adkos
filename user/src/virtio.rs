//! The legacy virtio PCI transport over I/O ports: feature negotiation,
//! device status and split virtqueues.
//!
//! Attack: pending COB-2, fuzz what a hostile disk, USB controller or network
//! card answers

use super::{Dma, Error, barrier, port_read, port_write};

pub const NEXT: u16 = 1;
pub const DEVICE_WRITES: u16 = 2;
const HOST_FEATURES: u64 = 0x00;
const GUEST_FEATURES: u64 = 0x04;
const QUEUE_ADDRESS: u64 = 0x08;
const QUEUE_SIZE: u64 = 0x0c;
const QUEUE_SELECT: u64 = 0x0e;
const QUEUE_NOTIFY: u64 = 0x10;
const STATUS: u64 = 0x12;
const QUEUE_VECTOR: u64 = 0x16;
const ACKNOWLEDGE: u32 = 1;
const DRIVER: u32 = 2;
const DRIVER_OK: u32 = 4;
const PAGE: usize = 4096;

pub fn begin(device: u64, wanted: u32) -> Result<u32, Error> {
    reset(device)?;
    port_write(device, STATUS, ACKNOWLEDGE, 1)?;
    port_write(device, STATUS, ACKNOWLEDGE | DRIVER, 1)?;
    let features = port_read(device, HOST_FEATURES, 4)? & wanted;
    port_write(device, GUEST_FEATURES, features, 4)?;
    Ok(features)
}

#[must_use]
pub const fn config(interrupts: bool) -> u64 {
    if interrupts { 0x18 } else { 0x14 }
}

pub fn ready(device: u64) -> Result<u64, Error> {
    port_write(device, STATUS, ACKNOWLEDGE | DRIVER | DRIVER_OK, 1)
}

pub fn reset(device: u64) -> Result<u64, Error> {
    port_write(device, STATUS, 0, 1)
}

#[derive(Debug)]
pub struct Queue {
    device: u64,
    index: u16,
    ring: Dma,
    size: u16,
    avail: usize,
    used: usize,
    offered: u16,
    taken: u16,
}

impl Queue {
    #[expect(
        clippy::arithmetic_side_effects,
        reason = "a queue of at most u16::MAX entries keeps every offset small, and its size is not zero"
    )]
    pub fn open(device: u64, memory: u64, index: u16, interrupts: bool) -> Result<Self, Error> {
        port_write(device, QUEUE_SELECT, index.into(), 2)?;
        if interrupts {
            port_write(device, QUEUE_VECTOR, 0, 2)?;
            if port_read(device, QUEUE_VECTOR, 2)? != 0 {
                return Err(Error::NotFound);
            }
        }
        let size =
            u16::try_from(port_read(device, QUEUE_SIZE, 2)?).map_err(|_| Error::BadAddress)?;
        if size == 0 {
            return Err(Error::NotFound);
        }
        let entries = usize::from(size);
        let avail = 16 * entries;
        let used = (avail + 6 + 2 * entries).next_multiple_of(PAGE);
        let pages = (used + 6 + 8 * entries).div_ceil(PAGE);
        let ring = Dma::allocate(memory, pages as u64)?;
        let frame = u32::try_from(ring.physical() / PAGE as u64).map_err(|_| Error::BadAddress)?;
        port_write(device, QUEUE_ADDRESS, frame, 4)?;
        Ok(Self {
            device,
            index,
            ring,
            size,
            avail,
            used,
            offered: 0,
            taken: 0,
        })
    }

    #[must_use]
    pub const fn size(&self) -> u16 {
        self.size
    }

    pub fn describe(&mut self, slot: u16, physical: u64, len: u32, flags: u16) -> bool {
        let mut entry = [0; 16];
        entry[..8].copy_from_slice(&physical.to_le_bytes());
        entry[8..12].copy_from_slice(&len.to_le_bytes());
        entry[12..14].copy_from_slice(&flags.to_le_bytes());
        entry[14..].copy_from_slice(&slot.wrapping_add(1).to_le_bytes());
        slot < self.size && self.ring.write(16 * usize::from(slot), &entry)
    }

    #[expect(
        clippy::arithmetic_side_effects,
        reason = "a queue of at most u16::MAX entries keeps every offset small, and its size is not zero"
    )]
    pub fn offer(&mut self, head: u16) -> Result<(), Error> {
        let at = self.avail + 4 + 2 * usize::from(self.offered % self.size);
        if !self.ring.write(at, &head.to_le_bytes()) {
            return Err(Error::BadAddress);
        }
        barrier();
        self.offered = self.offered.wrapping_add(1);
        if !self.ring.write(self.avail + 2, &self.offered.to_le_bytes()) {
            return Err(Error::BadAddress);
        }
        barrier();
        port_write(self.device, QUEUE_NOTIFY, self.index.into(), 2).map(drop)
    }

    #[expect(
        clippy::arithmetic_side_effects,
        reason = "a queue of at most u16::MAX entries keeps every offset small, and its size is not zero"
    )]
    pub fn take(&mut self) -> Option<(u16, usize)> {
        barrier();
        let done = u16::try_from(self.ring.word(self.used)? >> 16).ok()?;
        if done == self.taken {
            return None;
        }
        let at = self.used + 4 + 8 * usize::from(self.taken % self.size);
        let element = self.ring.read::<8>(at)?;
        self.taken = self.taken.wrapping_add(1);
        let head = u32::from_le_bytes([element[0], element[1], element[2], element[3]]);
        let len = u32::from_le_bytes([element[4], element[5], element[6], element[7]]);
        Some((u16::try_from(head).ok()?, usize::try_from(len).ok()?))
    }
}
