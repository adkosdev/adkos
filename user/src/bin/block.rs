#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use adkos_user::{
    Dma, Error,
    block::{self, Bus, Identity, SERIAL},
    blocked_dma, clock, deadline, driver, pause, port_read,
    virtio::{self, DEVICE_WRITES, NEXT, Queue},
};

adkos_user::entry!(main);

const DEVICE: u64 = 0;
const MEMORY: u64 = 1;
const CONSOLE: u64 = 2;
const CLIENT: u64 = 3;
const READ: u32 = 0;
const WRITE: u32 = 1;
const FLUSH: u32 = 4;
/// Asks for the device's serial number, 20 bytes.
const GET_ID: u32 = 8;
/// The device has a write cache that `FLUSH` empties.
const FEATURE_FLUSH: u32 = 1 << 9;
const HEADER: usize = 0;
const RESULT: usize = 16;
const DATA: usize = 4096;
const INTERRUPT: u64 = 4;
const LIMIT: u64 = 2000;
/// Emptying a write cache can take far longer than one transfer.
const FLUSH_LIMIT: u64 = 60_000;
const PAUSE: u64 = 10;

struct Disk {
    queue: Queue,
    buffer: Dma,
    line: Option<u64>,
    /// The device offered `FEATURE_FLUSH`; without it, it writes through.
    flushes: bool,
    /// A request timed out and the device may still own its buffers, so no
    /// other request is sent.
    stuck: bool,
}

impl Disk {
    fn open(interrupts: bool) -> Result<Self, Error> {
        let features = virtio::begin(DEVICE, FEATURE_FLUSH)?;
        let queue = Queue::open(DEVICE, MEMORY, 0, interrupts)?;
        let buffer = Dma::allocate(MEMORY, 2)?;
        virtio::ready(DEVICE)?;
        let line = interrupts.then_some(INTERRUPT);
        Ok(Self {
            queue,
            buffer,
            line,
            flushes: features & FEATURE_FLUSH != 0,
            stuck: false,
        })
    }

    fn request(&mut self, kind: u32, sector: u64, data: &mut [u8]) -> Result<(), Error> {
        if self.stuck {
            return Err(Error::WouldBlock);
        }
        let len = u32::try_from(data.len()).map_err(|_| Error::BadAddress)?;
        let mut header = [0; 16];
        header[..4].copy_from_slice(&kind.to_le_bytes());
        header[8..].copy_from_slice(&sector.to_le_bytes());
        let incoming = if kind == READ || kind == GET_ID {
            DEVICE_WRITES
        } else {
            0
        };
        let at = |offset: usize| {
            self.buffer
                .physical
                .checked_add(offset as u64)
                .ok_or(Error::BadAddress)
        };
        let (header_at, data_at, result_at) = (at(HEADER)?, at(DATA)?, at(RESULT)?);
        let ready = self.buffer.write(HEADER, &header)
            && self.buffer.write(RESULT, &[0xff])
            && if data.is_empty() {
                self.queue.describe(0, header_at, 16, NEXT)
                    && self.queue.describe(1, result_at, 1, DEVICE_WRITES)
            } else {
                self.buffer.write(DATA, data)
                    && self.queue.describe(0, header_at, 16, NEXT)
                    && self.queue.describe(1, data_at, len, NEXT | incoming)
                    && self.queue.describe(2, result_at, 1, DEVICE_WRITES)
            };
        if !ready {
            return Err(Error::BadAddress);
        }
        self.queue.offer(0)?;
        let limit = deadline(if kind == FLUSH { FLUSH_LIMIT } else { LIMIT });
        while clock() < limit {
            if self.queue.take().is_some() {
                if self.buffer.read::<1>(RESULT) != Some([0]) {
                    return Err(Error::BadAddress);
                }
                return if self.buffer.read_into(DATA, data) {
                    Ok(())
                } else {
                    Err(Error::BadAddress)
                };
            }
            pause(self.line, PAUSE);
        }
        self.stuck = true;
        Err(Error::WouldBlock)
    }

    /// The serial number the device reports, none if it refuses `GET_ID`;
    /// a virtio disk reports no model.
    fn read_identity(&mut self) -> Identity {
        let mut serial = [0; SERIAL];
        match self.request(GET_ID, 0, &mut serial) {
            Ok(()) => Identity::new(Bus::Virtio, &[], &serial),
            Err(_) => Identity::new(Bus::Virtio, &[], &[]),
        }
    }
}

/// Test mode's device: one `GET_ID` request, which moves no disk data,
/// whose status byte goes to [`driver::STRAY`]. The stray DMA is that byte,
/// so even an IOMMU that let it through would get one byte written in the
/// first MiB.
struct Stray {
    queue: Option<Queue>,
    buffer: Dma,
}

impl driver::StrayDma for Stray {
    fn reset(&mut self) -> Result<(), Error> {
        self.queue = None;
        virtio::begin(DEVICE, 0)?;
        let mut queue = Queue::open(DEVICE, MEMORY, 0, false)?;
        let mut header = [0; 16];
        header[..4].copy_from_slice(&GET_ID.to_le_bytes());
        let (header_at, data_at) = (self.buffer.bus(HEADER)?, self.buffer.bus(DATA)?);
        let ready = self.buffer.write(HEADER, &header)
            && queue.describe(0, header_at, 16, NEXT)
            && queue.describe(1, data_at, 20, NEXT | DEVICE_WRITES)
            && queue.describe(2, driver::STRAY, 1, DEVICE_WRITES);
        if !ready {
            return Err(Error::BadAddress);
        }
        virtio::ready(DEVICE)?;
        self.queue = Some(queue);
        Ok(())
    }

    fn stray(&mut self) {
        if let Some(queue) = &mut self.queue {
            let _ = queue.offer(0);
        }
    }

    fn stop(&mut self) {
        let _ = virtio::reset(DEVICE);
    }

    fn blocked(&mut self) -> Result<Option<u64>, Error> {
        blocked_dma(MEMORY)
    }
}

/// Test mode: says whether the IOMMU blocked the device's stray DMA, and
/// leaves the device reset; it reads no sector.
fn prove_blocked_dma() -> u64 {
    let Ok(buffer) = Dma::allocate(MEMORY, 2) else {
        return 1;
    };
    let mut stray = Stray {
        queue: None,
        buffer,
    };
    let blocked = driver::prove_blocked_dma(&mut stray);
    driver::say_blocked(CONSOLE, "block", blocked);
    0
}

fn main(argument: u64) -> u64 {
    if argument & driver::TEST_MODE != 0 {
        return prove_blocked_dma();
    }
    let code = serve(argument == 1);
    if virtio::reset(DEVICE).is_err() {
        return 6;
    }
    code
}

fn serve(interrupts: bool) -> u64 {
    let Ok(mut disk) = Disk::open(interrupts) else {
        return 1;
    };
    let capacity = virtio::config(interrupts);
    let capacity = [capacity, capacity.saturating_add(4)]
        .map(|offset| port_read(DEVICE, offset, 4).map(u64::from));
    let [Ok(low), Ok(high)] = capacity else {
        return 2;
    };
    let identity = disk.read_identity();
    let mut disk = Sized {
        disk,
        sectors: high << 32 | low,
        identity,
    };
    block::serve(&mut disk, "block", CONSOLE, CLIENT)
}

/// The device with what it reported once at start.
struct Sized {
    disk: Disk,
    sectors: u64,
    identity: Identity,
}

impl block::Disk for Sized {
    fn sectors(&self) -> u64 {
        self.sectors
    }

    fn transfer(&mut self, write: bool, sector: u64, data: &mut [u8]) -> Result<(), Error> {
        self.disk
            .request(if write { WRITE } else { READ }, sector, data)
    }

    fn flush(&mut self) -> Result<(), Error> {
        if self.disk.flushes {
            self.disk.request(FLUSH, 0, &mut [])
        } else {
            Ok(())
        }
    }

    fn identity(&self) -> Option<Identity> {
        Some(self.identity)
    }
}
