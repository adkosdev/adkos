//! Attack: pending COB-2, fuzz what a hostile disk, USB controller or network
//! card answers

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

use adkos_disk::virtio;
use adkos_user::protocol::patience;
use adkos_user::{
    Dma, Error, Interrupts, PAGE, Patience,
    block::{self, Bus, Identity, MAX_TRANSFER, SERIAL},
    blocked_dma,
    driver::{self, Step},
    pause,
    virtio::{DEVICE_WRITES, Device, NEXT, Queue},
};

adkos_user::entry!(main);

const DEVICE: u64 = 0;
const MEMORY: u64 = 1;
const CONSOLE: u64 = 2;
const CLIENT: u64 = 3;
const CONFIG: u64 = 4;
const READ: u32 = 0;
const WRITE: u32 = 1;
const FLUSH: u32 = 4;
/// Asks for the device's serial number, 20 bytes.
const GET_ID: u32 = 8;
/// The device has a write cache that `FLUSH` empties.
const FEATURE_FLUSH: u32 = 1 << 9;
/// The device says the most bytes that one descriptor of a request may have.
const FEATURE_LONGEST: u32 = 1 << 1;
const HEADER: usize = 0;
const RESULT: usize = 16;
const DATA: usize = 4096;
const INTERRUPT: u64 = CONFIG + 1;
/// The disk's capacity in 512-byte sectors, in its configuration.
const CAPACITY: usize = 0;
/// The 64 bits there whose high half is the most bytes of a descriptor.
const LONGEST_AT: usize = 4;
const LIMIT: u64 = 2000;
/// Emptying a write cache can take far longer than one transfer.
const FLUSH_LIMIT: u64 = 60_000;
const _: () = assert!(patience::DISK > 2 * FLUSH_LIMIT);
const PAUSE: u64 = 10;

struct Disk {
    device: Device,
    queue: Queue,
    buffer: Dma,
    interrupts: Option<Interrupts>,
    /// The device offered `FEATURE_FLUSH`; without it, it writes through.
    flushes: bool,
    /// The most bytes one request moves.
    most: usize,
    /// A request timed out and the device may still own its buffers, so no
    /// other request is sent.
    stuck: bool,
}

impl Disk {
    fn open(interrupts: bool) -> Result<Self, driver::Failure> {
        let interrupts = driver::interrupts(interrupts, &[INTERRUPT]).step("interrupt")?;
        let (device, (flushes, most, queue, buffer)) = Device::open(DEVICE, CONFIG)
            .step("registers")?
            .set_up(|device| {
                let features = device.begin(FEATURE_FLUSH | FEATURE_LONGEST)?;
                let queue = Queue::open(device, MEMORY, 0, interrupts.is_some())?;
                let buffer = Dma::allocate(MEMORY, (DATA + MAX_TRANSFER) as u64)?;
                let most = if features & FEATURE_LONGEST == 0 {
                    MAX_TRANSFER
                } else {
                    virtio::longest(device.config_wide(LONGEST_AT)? >> 32, MAX_TRANSFER)
                        .ok_or(Error::WrongObject)?
                };
                device.ready();
                Ok::<_, Error>((features & FEATURE_FLUSH != 0, most, queue, buffer))
            })
            .step("start")?;
        Ok(Self {
            device,
            queue,
            buffer,
            interrupts,
            flushes,
            most,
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
        let at = |offset: usize| self.buffer.bus(offset);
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
        let whole = 0..self.buffer.len();
        self.buffer.hand_over(whole.clone())?;
        self.queue.offer(&mut self.device, 0)?;
        let mut patience = Patience::new(if kind == FLUSH { FLUSH_LIMIT } else { LIMIT });
        loop {
            if self.queue.take().is_some() {
                self.buffer.take_back(whole)?;
                if self.buffer.read::<1>(RESULT) != Some([0]) {
                    return Err(Error::BadAddress);
                }
                return if self.buffer.read_into(DATA, data) {
                    Ok(())
                } else {
                    Err(Error::BadAddress)
                };
            }
            if patience.ran_out() {
                break;
            }
            pause(self.interrupts.as_ref(), PAUSE);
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

/// Test mode's device: one `GET_ID` request, which moves no disk data, its
/// header and serial in the driver's memory and its status byte at
/// [`driver::STRAY`]. The stray DMA is that byte, so even an IOMMU that let
/// it through would get one byte written in the first MiB.
struct Stray {
    device: Device,
    buffer: Dma,
    queue: Option<Queue>,
}

impl driver::StrayDma for Stray {
    /// Resets the device and sets up its first queue with the request,
    /// in a ring of its own each time, without offering it yet.
    fn reset(&mut self) -> Result<(), Error> {
        self.queue = None;
        self.device.begin(0)?;
        let mut queue = Queue::open(&mut self.device, MEMORY, 0, false)?;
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
        self.buffer.hand_over(0..self.buffer.len())?;
        self.device.ready();
        self.queue = Some(queue);
        Ok(())
    }

    fn stray(&mut self) {
        if let Some(queue) = &mut self.queue {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "a request not offered shows as no blocked DMA"
            )]
            let _ = queue.offer(&mut self.device, 0);
        }
    }

    fn stop(&mut self) {
        self.queue = None;
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the device is given up whether or not it resets in time"
        )]
        let _ = self.device.reset();
    }

    fn blocked(&mut self) -> Result<Option<u64>, Error> {
        blocked_dma(MEMORY)
    }
}

/// Test mode: says whether the IOMMU blocked the device's stray DMA,
/// `untested` without an IOMMU, and leaves a device it touched reset; it
/// reads no sector.
fn prove_blocked_dma() -> u64 {
    if blocked_dma(MEMORY).is_err() {
        driver::say_blocked(CONSOLE, "block", driver::Blocked::Untested);
        return 0;
    }
    let opened = Device::open(DEVICE, CONFIG)
        .step("device")
        .and_then(|mut device| {
            device.reset().step("reset")?;
            let buffer = Dma::allocate(MEMORY, 2 * PAGE).step("memory")?;
            Ok(Stray {
                device,
                buffer,
                queue: None,
            })
        });
    let mut stray = match opened {
        Ok(stray) => stray,
        Err(failure) => {
            driver::report(CONSOLE, "block", failure);
            return 1;
        }
    };
    let blocked = driver::prove_blocked_dma(&mut stray);
    driver::say_disk_proof(CONSOLE, "block", blocked, || {
        Dma::allocate(MEMORY, PAGE).is_ok()
    });
    0
}

fn main(argument: u64) -> u64 {
    if argument & driver::TEST_MODE != 0 {
        return prove_blocked_dma();
    }
    let mut disk = match Disk::open(argument == 1) {
        Ok(disk) => disk,
        Err(failure) => {
            driver::report(CONSOLE, "block", failure);
            return 1;
        }
    };
    let code = serve(&mut disk);
    if disk.device.reset().is_err() {
        return 6;
    }
    code
}

fn serve(disk: &mut Disk) -> u64 {
    let Ok(sectors) = disk.device.config_wide(CAPACITY) else {
        return 2;
    };
    let identity = disk.read_identity();
    let mut disk = Sized {
        disk,
        sectors,
        identity,
    };
    block::serve(&mut disk, "block", CONSOLE, CLIENT)
}

/// The device with what it reported once at start.
struct Sized<'a> {
    disk: &'a mut Disk,
    sectors: u64,
    identity: Identity,
}

impl block::Disk for Sized<'_> {
    fn sectors(&self) -> u64 {
        self.sectors
    }

    fn most(&self) -> usize {
        self.disk.most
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

    fn cached(&self) -> Option<bool> {
        Some(self.disk.flushes)
    }
}
