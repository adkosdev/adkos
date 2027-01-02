//! The block protocol, served by the disk drivers.
//!
//! Attack: `fuzz serve_block`

use adkos_abi::Error;
use adkos_protocols::block::{
    BufferRequest, Bus, Failure, MAX_DATA, MAX_SECTORS, MODEL, ReadRequest, Request, SERIAL,
    WriteRequest, on_lane,
};

pub use adkos_protocols::block::SECTOR;

/// The most bytes one call moves.
pub const MAX_BYTES: usize = SECTOR * MAX_SECTORS;

/// The most bytes the drivers move at once: what is left of their DMA memory
/// beside their queues.
pub const MAX_TRANSFER: usize = 32 << 10;

pub trait Disk {
    fn sectors(&self) -> u64;
    /// The most bytes one `transfer` moves: whole sectors, and [`MAX_BYTES`]
    /// at least.
    fn most(&self) -> usize {
        MAX_BYTES
    }
    /// `data` holds whole sectors, one at least and no more than `most`.
    fn transfer(&mut self, write: bool, sector: u64, data: &mut [u8]) -> Result<(), Error>;
    /// Puts every write answered so far on stable storage, or answers
    /// `AccessDenied` if the disk refuses to, and always will.
    fn flush(&mut self) -> Result<(), Error>;
    /// The disk's bus, model name and serial number, which only a disk
    /// driver knows; no model or serial number unless it read them from the
    /// disk.
    fn identity(&self) -> Option<Identity> {
        None
    }
    /// Whether a write answered can still be lost with the power, until
    /// `flush`; `None` if the disk does not tell.
    fn cached(&self) -> Option<bool> {
        None
    }
}

/// What a log says of [`Disk::cached`].
#[must_use]
pub const fn cache_name(cached: Option<bool>) -> &'static str {
    match cached {
        Some(true) => "volatile",
        Some(false) => "none",
        None => "unknown",
    }
}

/// What a log says of a disk asked to empty its cache, which answers
/// `AccessDenied` if it refuses.
#[must_use]
pub const fn flush_name(answer: Result<(), Error>) -> &'static str {
    match answer {
        Ok(()) => "accepted",
        Err(Error::AccessDenied) => "refused",
        Err(_) => "failed",
    }
}

/// How many final characters of a serial number a log or console line may
/// show.
pub const SERIAL_SHOWN: usize = 4;

/// A disk's bus, model name and serial number, as `identity` answers them:
/// the text printable ASCII, without leading or trailing spaces or NULs. Its
/// `Debug` shows only the end of the serial number, as `serial_end` does.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Identity {
    pub bus: Bus,
    model: Field<MODEL>,
    serial: Field<SERIAL>,
}

impl Identity {
    /// Takes `model` and `serial` as the disk reports them, padded with
    /// spaces or NULs; a byte past the field's length is dropped and a byte
    /// that is not printable ASCII, such as a control character, becomes `?`.
    #[must_use]
    pub fn new(bus: Bus, model: &[u8], serial: &[u8]) -> Self {
        Self {
            bus,
            model: Field::new(model),
            serial: Field::new(serial),
        }
    }

    /// The model name, empty if the disk reports none.
    #[must_use]
    pub fn model(&self) -> &[u8] {
        self.model.bytes()
    }

    /// The whole serial number, empty if the disk reports none. Only the
    /// person confirming a step on the disk may see it, never a log.
    #[must_use]
    pub fn serial(&self) -> &[u8] {
        self.serial.bytes()
    }

    /// The last `SERIAL_SHOWN` characters of the serial number, which is all
    /// a log may show of it; empty for a serial number that short.
    #[must_use]
    pub fn serial_end(&self) -> &[u8] {
        self.last(SERIAL_SHOWN)
    }

    /// The fewest final characters of the serial number, `SERIAL_SHOWN` at
    /// least, that no serial number of `others` ends with as [`shown`], so
    /// the person tells this disk from them by its end alone. Empty when
    /// that would show the whole serial number or none does, as when two
    /// disks report the same one.
    #[must_use]
    pub fn telling_end<'o>(&self, others: impl IntoIterator<Item = &'o Self>) -> &[u8] {
        let shared = others
            .into_iter()
            .map(|other| shared_end(self.serial(), other.serial()))
            .max()
            .unwrap_or(0);
        self.last(shared.saturating_add(1).max(SERIAL_SHOWN))
    }

    /// The last `count` characters of the serial number, or none if that is
    /// all of it.
    fn last(&self, count: usize) -> &[u8] {
        let serial = self.serial();
        serial
            .len()
            .checked_sub(count)
            .filter(|&start| start > 0)
            .and_then(|start| serial.get(start..))
            .unwrap_or_default()
    }
}

/// How many final bytes `one` and `other` share as a console shows them.
fn shared_end(one: &[u8], other: &[u8]) -> usize {
    one.iter()
        .rev()
        .zip(other.iter().rev())
        .take_while(|&(&a, &b)| shown(a) == shown(b))
        .count()
}

/// A byte of a model or serial number as a console shows it, a space as `_`,
/// so that no field it is written in can be split.
#[must_use]
pub const fn shown(byte: u8) -> u8 {
    if byte == b' ' { b'_' } else { byte }
}

/// The word that names a disk on `bus`, before its order on that bus.
#[must_use]
pub const fn bus_name(bus: Bus) -> &'static str {
    match bus {
        Bus::Nvme => "nvme",
        Bus::Sata => "sata",
        Bus::Usb => "usb",
        Bus::Virtio => "virtio",
        _ => "disk",
    }
}

impl core::fmt::Debug for Identity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Identity")
            .field("bus", &self.bus)
            .field("model", &format_args!("{}", self.model().escape_ascii()))
            .field(
                "serial_end",
                &format_args!("{}", self.serial_end().escape_ascii()),
            )
            .finish_non_exhaustive()
    }
}

/// Up to `N` bytes of identify text, kept without an allocation.
#[derive(Clone, Copy, PartialEq, Eq)]
struct Field<const N: usize> {
    bytes: [u8; N],
    len: usize,
}

impl<const N: usize> Field<N> {
    fn new(reported: &[u8]) -> Self {
        let reported = reported.get(..N).unwrap_or(reported);
        let padding = |byte: &u8| *byte == b' ' || *byte == 0;
        let start = reported.iter().position(|byte| !padding(byte));
        let end = reported.iter().rposition(|byte| !padding(byte));
        let text = start
            .zip(end)
            .and_then(|(start, end)| reported.get(start..=end))
            .unwrap_or_default();
        let mut bytes = [0; N];
        for (to, from) in bytes.iter_mut().zip(text) {
            *to = if from.is_ascii_graphic() || *from == b' ' {
                *from
            } else {
                b'?'
            };
        }
        Self {
            bytes,
            len: text.len(),
        }
    }

    fn bytes(&self) -> &[u8] {
        self.bytes.get(..self.len).unwrap_or_default()
    }
}

/// The sectors `first..first + sectors` of `disk`, served as a disk of their
/// own: a client of the window reaches nothing outside it.
#[derive(Debug)]
pub struct Window<D> {
    pub disk: D,
    pub first: u64,
    pub sectors: u64,
}

impl<D: Disk> Disk for Window<D> {
    fn sectors(&self) -> u64 {
        self.sectors
    }

    fn transfer(&mut self, write: bool, sector: u64, data: &mut [u8]) -> Result<(), Error> {
        let count = (data.len() / SECTOR) as u64;
        let inside = sector
            .checked_add(count)
            .filter(|&end| end <= self.sectors)
            .and_then(|end| self.first.checked_add(end));
        if inside.is_none() {
            return Err(Error::BadAddress);
        }
        self.disk
            .transfer(write, self.first.saturating_add(sector), data)
    }

    fn flush(&mut self) -> Result<(), Error> {
        self.disk.flush()
    }

    fn identity(&self) -> Option<Identity> {
        self.disk.identity()
    }
}

/// The page a client lends for sectors to move through.
pub trait Page {
    /// Copies from `offset` into `out`; returns how many bytes it copied.
    fn read_bytes(&self, offset: usize, out: &mut [u8]) -> usize;
    /// Copies `bytes` to `offset`; returns how many bytes it copied.
    fn write_bytes(&self, offset: usize, bytes: &[u8]) -> usize;
}

/// The answer to a block request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Answer<'d> {
    /// The client lends this memory; the driver maps it or refuses.
    Lend(u64),
    Size(u64),
    /// The sectors read that go back in the message: none with a page.
    Read(&'d [u8]),
    Written,
    Flushed,
    Identity(Identity),
    Failed(Failure),
    /// A method of a later level that this code does not serve.
    Unknown,
}

/// Answers `request` from the client that lent `page`, if any; `carried`
/// says it came on the lane.
pub fn answer<'d>(
    disk: &mut impl Disk,
    page: Option<&impl Page>,
    carried: bool,
    request: Request<'_>,
    data: &'d mut [u8; MAX_BYTES],
) -> Answer<'d> {
    let answer = match request {
        request if carried && !on_lane(request.method()) => Err(Failure::Refused),
        Request::Buffer(BufferRequest { memory, .. }) => return Answer::Lend(memory.raw()),
        Request::Size(_) => return Answer::Size(disk.sectors()),
        Request::Read(ReadRequest { sector, count, .. }) => {
            transfer(disk, page, (false, sector, count), &[], data).map(Answer::Read)
        }
        Request::Write(WriteRequest {
            sector,
            count,
            data: inline,
            ..
        }) => transfer(disk, page, (true, sector, count), inline.0, data).map(|_| Answer::Written),
        Request::Flush(_) => match disk.flush() {
            Ok(()) | Err(Error::AccessDenied) => Ok(Answer::Flushed),
            Err(_) => Err(Failure::Failed),
        },
        Request::Identity(_) => disk.identity().map(Answer::Identity).ok_or(Failure::Failed),
        _ => return Answer::Unknown,
    };
    answer.unwrap_or_else(Answer::Failed)
}

/// Moves `count` sectors between the disk and the client's page or,
/// without one, `inline`; returns the sectors read that go back inline.
fn transfer<'d>(
    disk: &mut impl Disk,
    page: Option<&impl Page>,
    (write, sector, count): (bool, u64, u8),
    inline: &[u8],
    data: &'d mut [u8; MAX_BYTES],
) -> Result<&'d [u8], Failure> {
    let count = usize::from(count);
    let most = if page.is_some() {
        MAX_SECTORS
    } else {
        MAX_DATA / SECTOR
    };
    let inside = sector
        .checked_add(count as u64)
        .is_some_and(|end| end <= disk.sectors());
    if !inside || !(1..=most).contains(&count) {
        return Err(Failure::Refused);
    }
    let data = count
        .checked_mul(SECTOR)
        .and_then(|len| data.get_mut(..len))
        .ok_or(Failure::Refused)?;
    let taken = match (write, page) {
        (false, _) => inline.is_empty(),
        (true, Some(page)) => inline.is_empty() && page.read_bytes(0, data) == data.len(),
        (true, None) if inline.len() == data.len() => {
            data.copy_from_slice(inline);
            true
        }
        (true, None) => false,
    };
    if !taken {
        return Err(Failure::Refused);
    }
    disk.transfer(write, sector, data)
        .map_err(|_| Failure::Failed)?;
    match page {
        _ if write => Ok(&[]),
        Some(page) if page.write_bytes(0, data) == data.len() => Ok(&[]),
        Some(_) => Err(Failure::Refused),
        None => Ok(data),
    }
}
