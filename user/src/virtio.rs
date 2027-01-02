//! The modern virtio PCI transport (Virtio 1.2, 4.1): the device's
//! structures that the capabilities of its configuration space locate in its
//! registers, feature negotiation, device status and split virtqueues. A
//! device driven through it offers `VIRTIO_F_ACCESS_PLATFORM`, so that a
//! hypervisor sends its DMA through the IOMMU, or the kernel gives it none
//! outside test mode.
//!
//! Attack: pending COB-2, fuzz what a hostile disk, USB controller or network
//! card answers

use adkos_abi::CONFIG_BYTES;
use adkos_bytes::Fields;

use super::{Dma, Error, Patience, Registers, clock, read_record, yield_now};

pub const NEXT: u16 = 1;
pub const DEVICE_WRITES: u16 = 2;
const PAGE: usize = 4096;
/// The entries a queue holds at most, so that its ring takes a few pages
/// whatever size the device offers.
const MOST_ENTRIES: u16 = 256;
/// How long a reset may take before the device counts as stuck.
const RESET_LIMIT: u64 = 1000;

const STATUS_REGISTER: usize = 0x06;
const HAS_CAPABILITIES: u8 = 1 << 4;
const CAPABILITY_POINTER: usize = 0x34;
const VENDOR_SPECIFIC: u8 = 0x09;
const MAX_CAPABILITIES: usize = 48;
const COMMON: u8 = 1;
const NOTIFY: u8 = 2;
const DEVICE: u8 = 4;
/// A notify capability carries its multiplier after the common 16 bytes.
const NOTIFY_CAPABILITY: u8 = 20;

const DEVICE_FEATURE_SELECT: usize = 0x00;
const DEVICE_FEATURE: usize = 0x04;
const DRIVER_FEATURE_SELECT: usize = 0x08;
const DRIVER_FEATURE: usize = 0x0c;
const STATUS: usize = 0x14;
const GENERATION: usize = 0x15;
const QUEUE_SELECT: usize = 0x16;
const QUEUE_SIZE: usize = 0x18;
const QUEUE_VECTOR: usize = 0x1a;
const QUEUE_ENABLE: usize = 0x1c;
const QUEUE_NOTIFY_OFF: usize = 0x1e;
const QUEUE_DESCRIPTORS: usize = 0x20;
const QUEUE_DRIVER: usize = 0x28;
const QUEUE_DEVICE: usize = 0x30;
const COMMON_SIZE: usize = 0x38;

const ACKNOWLEDGE: u8 = 1;
const DRIVER: u8 = 2;
const DRIVER_OK: u8 = 4;
const FEATURES_OK: u8 = 8;
/// `VIRTIO_F_VERSION_1` and `VIRTIO_F_ACCESS_PLATFORM`, feature bits 32 and
/// 33, in the second feature word.
const VERSION_1: u32 = 1;
const ACCESS_PLATFORM: u32 = 1 << 1;

/// Where one of the device's structures lies: its BAR, and its offset and
/// length there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Region {
    pub bar: u8,
    pub offset: usize,
    pub len: usize,
}

/// The structures a device's configuration space locates: the common
/// configuration, the notification area with its multiplier, and the
/// device-specific configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Layout {
    pub common: Region,
    pub notify: (Region, u32),
    pub device: Region,
}

impl Layout {
    /// Reads the layout from the first 256 bytes of a configuration space,
    /// which the device chose: each structure must be listed, lie in the
    /// BAR of the common configuration and inside its `registers` bytes.
    #[must_use]
    pub fn find(config: &[u8; CONFIG_BYTES], registers: usize) -> Option<Self> {
        let common = capability(config, COMMON)?;
        let notify = capability(config, NOTIFY)?;
        let device = capability(config, DEVICE)?;
        let multiplier = (config.get(notify.0.saturating_add(2)).copied()? >= NOTIFY_CAPABILITY)
            .then(|| dword(config, notify.0.saturating_add(16)))
            .flatten()?;
        let fits = |region: Region| {
            region.bar == common.1.bar
                && region
                    .offset
                    .checked_add(region.len)
                    .is_some_and(|end| end <= registers)
        };
        (common.1.len >= COMMON_SIZE && [common.1, notify.1, device.1].into_iter().all(fits))
            .then_some(Self {
                common: common.1,
                notify: (notify.1, multiplier),
                device: device.1,
            })
    }
}

/// The first virtio capability of `kind` and its offset in `config`.
fn capability(config: &[u8; CONFIG_BYTES], kind: u8) -> Option<(usize, Region)> {
    if config[STATUS_REGISTER] & HAS_CAPABILITIES == 0 {
        return None;
    }
    let first = aligned(config[CAPABILITY_POINTER]);
    walk(first, kind, |at| {
        config.get(at..at.checked_add(16)?).filter(|_| at >= 0x40)
    })
}

/// The offset a capability pointer gives, without its two reserved low bits.
const fn aligned(pointer: u8) -> usize {
    (pointer & 0xfc) as usize
}

/// Follows the capability list from `at`, reading each 16-byte header with
/// `header_at`, for at most `MAX_CAPABILITIES` headers, so a list that loops
/// ends.
fn walk<'a>(
    mut at: usize,
    kind: u8,
    mut header_at: impl FnMut(usize) -> Option<&'a [u8]>,
) -> Option<(usize, Region)> {
    for _ in 0..MAX_CAPABILITIES {
        let header = header_at(at)?;
        if header.first() == Some(&VENDOR_SPECIFIC) && header.get(3) == Some(&kind) {
            let region = Region {
                bar: *header.get(4)?,
                offset: usize::try_from(dword(header, 8)?).ok()?,
                len: usize::try_from(dword(header, 12)?).ok()?,
            };
            return Some((at, region));
        }
        at = aligned(*header.get(1)?);
    }
    None
}

fn dword(config: &[u8], at: usize) -> Option<u32> {
    Fields::new(config).u32_le(at)
}

/// A virtio device: its mapped registers and where its structures lie in
/// them.
#[derive(Debug)]
pub struct Device {
    registers: Registers,
    layout: Layout,
}

impl Device {
    /// Maps the device's `registers` and finds its structures through the
    /// configuration space read with the `config` record.
    pub fn open(registers: u64, config: u64) -> Result<Self, Error> {
        let mut space = [0; CONFIG_BYTES];
        if read_record(config, 0, &mut space)? != CONFIG_BYTES {
            return Err(Error::NotFound);
        }
        let registers = Registers::map(registers)?;
        let layout = Layout::find(&space, registers.bytes()).ok_or(Error::NotFound)?;
        Ok(Self { registers, layout })
    }

    /// Resets the device, then accepts the features it offers out of
    /// `wanted` (the first 32), with `VIRTIO_F_VERSION_1`, which it must
    /// offer, and `VIRTIO_F_ACCESS_PLATFORM` where it does. Returns the
    /// features of `wanted` accepted.
    pub fn begin(&mut self, wanted: u32) -> Result<u32, Error> {
        self.reset()?;
        self.set_status(ACKNOWLEDGE);
        self.set_status(ACKNOWLEDGE | DRIVER);
        let offered = [0, 1].map(|word| {
            self.write_common(DEVICE_FEATURE_SELECT, word);
            self.registers.read(self.common(DEVICE_FEATURE))
        });
        if offered[1] & VERSION_1 == 0 {
            return Err(Error::NotFound);
        }
        let accepted = [
            offered[0] & wanted,
            offered[1] & (VERSION_1 | ACCESS_PLATFORM),
        ];
        for (word, features) in (0..).zip(accepted) {
            self.write_common(DRIVER_FEATURE_SELECT, word);
            self.write_common(DRIVER_FEATURE, features);
        }
        self.set_status(ACKNOWLEDGE | DRIVER | FEATURES_OK);
        if self.status() & FEATURES_OK == 0 {
            return Err(Error::NotFound);
        }
        Ok(accepted[0])
    }

    pub fn ready(&mut self) {
        self.set_status(ACKNOWLEDGE | DRIVER | FEATURES_OK | DRIVER_OK);
    }

    /// Runs `setup` on the device, and resets the device when `setup`
    /// fails, so that a driver that gives up leaves no queue running.
    pub fn set_up<T, E>(
        mut self,
        setup: impl FnOnce(&mut Self) -> Result<T, E>,
    ) -> Result<(Self, T), E> {
        match setup(&mut self) {
            Ok(value) => Ok((self, value)),
            Err(error) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the device is given up whether or not it resets in time"
                )]
                let _ = self.reset();
                Err(error)
            }
        }
    }

    /// Resets the device and waits until it says it has, so that it no
    /// longer touches the memory it was given.
    pub fn reset(&mut self) -> Result<(), Error> {
        self.set_status(0);
        let mut patience = reset_patience(clock());
        while self.status() != 0 {
            if patience.ran_out() {
                return Err(Error::TimedOut);
            }
            yield_now();
        }
        Ok(())
    }

    /// A byte of the device-specific configuration.
    pub fn config_byte(&self, offset: usize) -> Result<u8, Error> {
        let at = self.config(offset, 1)?;
        Ok(self.registers.read_byte(at))
    }

    /// A 64-bit field of the device-specific configuration, read as two
    /// dwords until the device's configuration generation holds still.
    pub fn config_wide(&self, offset: usize) -> Result<u64, Error> {
        let at = self.config(offset, 8)?;
        for _ in 0..3 {
            let before = self.registers.read_byte(self.common(GENERATION));
            let low = self.registers.read(at);
            let high = self.registers.read(at.saturating_add(4));
            if self.registers.read_byte(self.common(GENERATION)) == before {
                return Ok(u64::from(high) << 32 | u64::from(low));
            }
        }
        Err(Error::WouldBlock)
    }

    fn config(&self, offset: usize, len: usize) -> Result<usize, Error> {
        let device = self.layout.device;
        (offset.saturating_add(len) <= device.len)
            .then(|| device.offset.saturating_add(offset))
            .ok_or(Error::BadAddress)
    }

    const fn common(&self, offset: usize) -> usize {
        self.layout.common.offset.saturating_add(offset)
    }

    fn write_common(&mut self, offset: usize, value: u32) {
        self.registers.write(self.common(offset), value);
    }

    fn status(&self) -> u8 {
        self.registers.read_byte(self.common(STATUS))
    }

    fn set_status(&mut self, status: u8) {
        self.registers.write_byte(self.common(STATUS), status);
    }
}

#[derive(Debug)]
pub struct Queue {
    index: u16,
    notify: usize,
    ring: Dma,
    size: u16,
    avail: usize,
    used: usize,
    offered: u16,
    taken: u16,
}

impl Queue {
    /// Sets up queue `index` with at most 256 entries in DMA
    /// memory from the `memory` handle, with interrupt vector 0 when
    /// `interrupts`, and enables it.
    #[expect(
        clippy::arithmetic_side_effects,
        reason = "a queue of at most MOST_ENTRIES entries keeps every offset small"
    )]
    pub fn open(
        device: &mut Device,
        memory: u64,
        index: u16,
        interrupts: bool,
    ) -> Result<Self, Error> {
        let common = device.layout.common.offset;
        let at = |offset: usize| common + offset;
        device.registers.write_u16(at(QUEUE_SELECT), index);
        let size = device.registers.read_u16(at(QUEUE_SIZE)).min(MOST_ENTRIES);
        if size == 0 {
            return Err(Error::NotFound);
        }
        device.registers.write_u16(at(QUEUE_SIZE), size);
        if interrupts {
            device.registers.write_u16(at(QUEUE_VECTOR), 0);
            if device.registers.read_u16(at(QUEUE_VECTOR)) != 0 {
                return Err(Error::NotFound);
            }
        }
        let entries = usize::from(size);
        let avail = 16 * entries;
        let used = (avail + 6 + 2 * entries).next_multiple_of(PAGE);
        let bytes = used + 6 + 8 * entries;
        let ring = Dma::allocate(memory, bytes as u64)?;
        for (register, offset) in [
            (QUEUE_DESCRIPTORS, 0),
            (QUEUE_DRIVER, avail),
            (QUEUE_DEVICE, used),
        ] {
            let [low, high] = halves(ring.bus(offset)?);
            device.registers.write(at(register), low);
            device.registers.write(at(register) + 4, high);
        }
        let notify = notify_at(
            device.layout.notify,
            device.registers.read_u16(at(QUEUE_NOTIFY_OFF)),
        )?;
        device.registers.write_u16(at(QUEUE_ENABLE), 1);
        Ok(Self {
            index,
            notify,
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

    pub fn describe(&mut self, slot: u16, address: u64, len: u32, flags: u16) -> bool {
        let mut entry = [0; 16];
        entry[..8].copy_from_slice(&address.to_le_bytes());
        entry[8..12].copy_from_slice(&len.to_le_bytes());
        entry[12..14].copy_from_slice(&flags.to_le_bytes());
        entry[14..].copy_from_slice(&slot.wrapping_add(1).to_le_bytes());
        slot < self.size && self.ring.write(16 * usize::from(slot), &entry)
    }

    /// Offers the chain that starts at `head` to `device` and notifies it.
    #[expect(
        clippy::arithmetic_side_effects,
        reason = "a queue of at most MOST_ENTRIES entries keeps every offset small, and its size is not zero"
    )]
    pub fn offer(&mut self, device: &mut Device, head: u16) -> Result<(), Error> {
        let at = self.avail + 4 + 2 * usize::from(self.offered % self.size);
        if !self.ring.write(at, &head.to_le_bytes()) {
            return Err(Error::BadAddress);
        }
        self.ring.hand_over(0..self.used)?;
        self.offered = self.offered.wrapping_add(1);
        if !self.ring.store_u16(self.avail + 2, self.offered) {
            return Err(Error::BadAddress);
        }
        self.ring.hand_over(self.avail..self.avail + 4)?;
        device.registers.write_u16(self.notify, self.index);
        Ok(())
    }

    #[expect(
        clippy::arithmetic_side_effects,
        reason = "a queue of at most MOST_ENTRIES entries keeps every offset small, and its size is not zero"
    )]
    /// The head and the length of the next chain the device is done with, if
    /// any. The device chooses both; a head too large for any queue reads as
    /// `u16::MAX`.
    pub fn take(&mut self) -> Option<(u16, usize)> {
        self.ring.take_back(self.used..self.used + 4).ok()?;
        let done = u16::try_from(self.ring.word(self.used)? >> 16).ok()?;
        if done == self.taken {
            return None;
        }
        let at = self.used + 4 + 8 * usize::from(self.taken % self.size);
        self.ring.take_back(at..at + 8).ok()?;
        let element = self.ring.read::<8>(at)?;
        self.taken = self.taken.wrapping_add(1);
        let element = Fields::new(&element);
        let (head, len) = (element.u32_le(0)?, element.u32_le(4)?);
        let head = u16::try_from(head).unwrap_or(u16::MAX);
        Some((head, usize::try_from(len).ok()?))
    }
}

/// The low and the high dword of `value`.
fn halves(value: u64) -> [u32; 2] {
    [value & u64::from(u32::MAX), value >> 32].map(|half| u32::try_from(half).unwrap_or(u32::MAX))
}

/// Where in the device's registers a queue whose `notify_off` is `offset` is
/// notified, in the notification area with its multiplier; the 16-bit write
/// must fit there.
fn notify_at((area, multiplier): (Region, u32), offset: u16) -> Result<usize, Error> {
    let within = usize::try_from(
        u32::from(offset)
            .checked_mul(multiplier)
            .ok_or(Error::BadAddress)?,
    )
    .map_err(|_| Error::BadAddress)?;
    let at = area.offset.checked_add(within).ok_or(Error::BadAddress)?;
    (within.saturating_add(2) <= area.len && at.is_multiple_of(2))
        .then_some(at)
        .ok_or(Error::BadAddress)
}

/// How long a reset may take, counted from the clock reading `now`.
const fn reset_patience(now: u64) -> Patience {
    Patience::starting(RESET_LIMIT, now)
}

#[cfg(test)]
mod tests;
