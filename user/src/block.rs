//! Disks over the `block` protocol: a client for a disk driver's channel, and
//! `serve` for a driver to answer its clients, also those that speak
//! `block_queue`.
//!
//! Attack: pending COB-3, logic moved to libraries with host tests, fuzz and
//! mutants

use core::fmt::Write;

use adkos_protocols::block_queue;

pub use adkos_protocols::block::*;
use adkos_wire::{Bytes, Handle, Header, Kind, MAX_MESSAGE, Wire, status};

use super::{
    Error, PAGE, Shared, Text,
    lane::{Bell, Lane, MESSAGE},
    protocol::{self, Speaks, patience},
    release, send, wait,
};

use adkos_serve::block::{Answer, Page, cache_name};
pub use adkos_serve::block::{Disk, Identity, MAX_BYTES, MAX_TRANSFER, flush_name};
use adkos_serve::block_queue::{Answer as Queued, Queue, Region};

/// Why a call did not succeed.
pub type Fault = protocol::Fault<Failure>;

/// Memory a client lent, as `adkos_serve` reads and writes it.
#[derive(Debug)]
pub(crate) struct Lent(Shared);

impl Lent {
    /// Maps `memory` and closes its handle.
    pub(crate) fn map(memory: u64) -> Option<Self> {
        let mapped = Shared::map_lent(memory);
        release(memory);
        mapped.ok().map(Self)
    }
}

impl Region for Lent {
    fn bytes(&self) -> u64 {
        size_of_val(self.0.words()) as u64
    }
}

impl Page for Lent {
    fn read_bytes(&self, offset: usize, out: &mut [u8]) -> usize {
        self.0.read_bytes(offset, out)
    }

    fn write_bytes(&self, offset: usize, bytes: &[u8]) -> usize {
        self.0.write_bytes(offset, bytes)
    }
}

#[derive(Debug)]
pub struct Client {
    channel: u64,
    /// How long a call waits for its answer, in milliseconds.
    limit: u64,
    lane: Option<Lane>,
    buffer: Option<Shared>,
}

impl crate::disk_parts::Driver for Client {
    fn transfer(&self, write: bool, sector: u64, data: &mut [u8]) -> bool {
        Self::transfer(self, write, sector, data)
    }

    fn flush(&self) -> bool {
        Self::flush(self)
    }
}

impl Client {
    /// Opens a lane on `channel` and lends the driver a buffer; without
    /// one, sectors travel in the messages.
    pub fn open(channel: u64) -> Result<Self, Error> {
        let lane = Lane::open(channel)?;
        let buffer = Self::lend(channel)?;
        Ok(Self {
            channel,
            limit: patience::DISK,
            lane: Some(lane),
            buffer,
        })
    }

    /// A client whose calls and sectors all travel in messages on
    /// `channel`, for a server that shares no memory with it
    /// ([`Server::inline`]) and itself waits for the disk's driver, as
    /// `files` does for the staging partition.
    #[must_use]
    pub const fn inline(channel: u64) -> Self {
        Self {
            channel,
            limit: patience::FILES,
            lane: None,
            buffer: None,
        }
    }

    /// The buffer the driver took, or `None` when it takes none. A driver that
    /// does not answer may still take it, so that is an error.
    fn lend(channel: u64) -> Result<Option<Shared>, Error> {
        let Ok((memory, buffer)) = Shared::create(PAGE) else {
            return Ok(None);
        };
        let request = Request::Buffer(BufferRequest::default().with_memory(Handle::new(memory)));
        let (mut reply, mut slot) = ([0; MAX_MESSAGE], 0);
        let lent = protocol::ask::<BufferResponse, _>(
            channel,
            patience::DISK,
            |call, bytes, handles| request.encode(call, SINCE, bytes, handles),
            (&mut reply, &mut slot),
            SINCE,
            Failure::from_value,
        );
        match lent {
            Ok(_) => Ok(Some(buffer)),
            Err(Fault::Channel(Error::TimedOut)) => Err(Error::TimedOut),
            Err(_) => Ok(None),
        }
    }

    fn call<'b, T: Wire<'b>>(
        &self,
        request: &Request<'_>,
        (reply, slot): (&'b mut [u8; MESSAGE], &'b mut u64),
    ) -> Result<T, Fault> {
        let encode = |call, bytes: &mut [u8], handles: &mut [u64]| {
            request.encode(call, SINCE, bytes, handles)
        };
        let Some(lane) = &self.lane else {
            let (reply, _) = reply
                .split_first_chunk_mut::<MAX_MESSAGE>()
                .ok_or(Fault::Channel(Error::BadAddress))?;
            return protocol::ask(
                self.channel,
                self.limit,
                encode,
                (reply, slot),
                SINCE,
                Failure::from_value,
            );
        };
        protocol::ask_lane(
            (lane, self.channel),
            self.limit,
            encode,
            reply,
            SINCE,
            Failure::from_value,
        )
    }

    /// Reads `data`, whole sectors of any number, from `sector` on.
    #[must_use]
    pub fn read_run(&self, sector: u64, data: &mut [u8]) -> bool {
        data.chunks_mut(MAX_SECTORS * SECTOR)
            .zip((sector..).step_by(MAX_SECTORS))
            .all(|(piece, at)| self.transfer(false, at, piece))
    }

    /// Writes `data` from `sector` on, its last sector padded with zeros.
    #[must_use]
    pub fn write_run(&self, sector: u64, data: &[u8]) -> bool {
        data.chunks(MAX_SECTORS * SECTOR)
            .zip((sector..).step_by(MAX_SECTORS))
            .all(|(piece, at)| {
                let mut padded = alloc::vec::Vec::from(piece);
                padded.resize(piece.len().next_multiple_of(SECTOR), 0);
                self.transfer(true, at, &mut padded)
            })
    }

    #[must_use]
    pub fn sectors(&self) -> Option<u64> {
        let (mut reply, mut slot) = ([0; MESSAGE], 0);
        let request = Request::Size(SizeRequest::default());
        let size = self.call::<SizeResponse>(&request, (&mut reply, &mut slot));
        size.ok().map(|size| size.sectors)
    }

    /// The disk's model name and serial number. `identity` does not travel
    /// on the lane, so it is asked on the channel.
    #[must_use]
    pub fn identity(&self) -> Option<Identity> {
        let request = Request::Identity(IdentityRequest::default());
        let (mut reply, mut slot) = ([0; MAX_MESSAGE], 0);
        let identity = protocol::ask::<IdentityResponse<'_>, _>(
            self.channel,
            self.limit,
            |call, bytes, handles| request.encode(call, SINCE, bytes, handles),
            (&mut reply, &mut slot),
            SINCE,
            Failure::from_value,
        )
        .ok()?;
        Some(Identity::new(
            identity.bus,
            identity.model.0,
            identity.serial.0,
        ))
    }

    /// Puts every write answered so far on stable storage.
    #[must_use]
    pub fn flush(&self) -> bool {
        let (mut reply, mut slot) = ([0; MESSAGE], 0);
        let request = Request::Flush(FlushRequest::default());
        self.call::<FlushResponse>(&request, (&mut reply, &mut slot))
            .is_ok()
    }

    /// `data` holds 1 to `MAX_SECTORS` whole sectors.
    pub fn transfer(&self, write: bool, sector: u64, data: &mut [u8]) -> bool {
        let count = data.len() / SECTOR;
        if !data.len().is_multiple_of(SECTOR) || !(1..=MAX_SECTORS).contains(&count) {
            return false;
        }
        let piece = if self.buffer.is_some() {
            MAX_BYTES
        } else {
            MAX_DATA
        };
        data.chunks_mut(piece)
            .zip((sector..).step_by(piece / SECTOR))
            .all(|(data, sector)| self.piece(write, sector, data))
    }

    fn piece(&self, write: bool, sector: u64, data: &mut [u8]) -> bool {
        let Ok(count) = u8::try_from(data.len() / SECTOR) else {
            return false;
        };
        let buffer = self.buffer.as_ref();
        let (mut reply, mut slot) = ([0; MESSAGE], 0);
        if write {
            let inline = match (&self.lane, buffer) {
                (_, None) => &*data,
                (Some(lane), Some(buffer)) if lane.fill(buffer, data) => &[][..],
                _ => return false,
            };
            let data = Bytes(inline);
            let request = Request::Write(
                WriteRequest::default()
                    .with_sector(sector)
                    .with_count(count)
                    .with_data(data),
            );
            return self
                .call::<WriteResponse>(&request, (&mut reply, &mut slot))
                .is_ok();
        }
        let request = Request::Read(ReadRequest::default().with_sector(sector).with_count(count));
        match (
            self.call::<ReadResponse<'_>>(&request, (&mut reply, &mut slot)),
            buffer,
        ) {
            (
                Ok(ReadResponse {
                    data: Bytes([]), ..
                }),
                Some(buffer),
            ) => buffer.read_bytes(0, data) == data.len(),
            (
                Ok(ReadResponse {
                    data: Bytes(read), ..
                }),
                None,
            ) if read.len() == data.len() => {
                data.copy_from_slice(read);
                true
            }
            _ => false,
        }
    }
}

/// The sectors of the first partition of type `kind` on `disk`, if its GPT
/// table lists one: its first sector and how many. All are on the disk, since
/// a table whose usable sectors go past its end does not load.
#[must_use]
pub fn find_partition(disk: &mut impl Disk, kind: [u8; 16]) -> Option<(u64, u64)> {
    let mut buffer = vec![0; adkos_gpt::TABLE_BUFFER];
    let table = adkos_gpt::Table::load(&mut Sectors(disk), &mut buffer)?;
    let (_, found) = table.of_kind(kind).next()?;
    let sectors = found.last.checked_sub(found.first)?.checked_add(1)?;
    Some((found.first, sectors))
}

/// A disk seen one sector at a time, as GPT tables read it.
struct Sectors<'d, D>(&'d mut D);

impl<D: Disk> adkos_gpt::Disk for Sectors<'_, D> {
    fn read(&mut self, block: u64, data: &mut [u8]) -> bool {
        data.chunks_mut(SECTOR).zip(block..).all(|(chunk, at)| {
            let mut sector = [0; SECTOR];
            let read = self.0.transfer(false, at, &mut sector).is_ok();
            for (to, from) in chunk.iter_mut().zip(sector) {
                *to = from;
            }
            read
        })
    }

    fn write(&mut self, block: u64, data: &[u8]) -> bool {
        data.chunks(SECTOR).zip(block..).all(|(chunk, at)| {
            let mut sector = [0; SECTOR];
            for (to, from) in sector.iter_mut().zip(chunk) {
                *to = *from;
            }
            self.0.transfer(true, at, &mut sector).is_ok()
        })
    }

    fn flush(&mut self) -> bool {
        self.0.flush().is_ok()
    }

    fn last_block(&self) -> u64 {
        self.0.sectors().saturating_sub(1)
    }
}

/// What a driver holds for its client.
#[derive(Debug)]
struct Peer {
    channel: u64,
    lane: Option<Lane>,
    buffer: Option<Lent>,
    /// What a client that speaks `block_queue` lent, or `None` if it may not
    /// speak it.
    queue: Option<Queue<Lent>>,
    /// The client may not lend memory for a lane.
    inline: bool,
    /// The client sent `buffer` already, or may not: another is refused, so the
    /// driver maps at most two pieces of its memory, besides the regions of its
    /// queue.
    lent: bool,
}

impl Peer {
    /// Sends `value`, or the error `code`, as the answer to `request`, on
    /// the lane when the request came on it. A client that stops draining
    /// its lane or channel only loses its own answers.
    fn reply<'v, T: Wire<'v>>(
        &self,
        (request, level): (&Header, u32),
        carried: bool,
        value: Result<&T, u32>,
    ) {
        if request.transaction == 0 {
            return;
        }
        let mut bytes = [0; MAX_MESSAGE];
        let Ok((len, _)) = adkos_wire::answer(request, value, level, &mut bytes, &mut []) else {
            return;
        };
        #[expect(
            clippy::indexing_slicing,
            reason = "the encoder returns a length within `bytes`"
        )]
        let answer = &bytes[..len];
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a client that stops draining its lane or channel only loses its own answers"
        )]
        let _ = match self.lane.as_ref().filter(|_| carried) {
            Some(lane) => lane.push(self.channel, answer),
            None => send(self.channel, answer, None).map(drop),
        };
    }

    fn lend(&mut self, memory: u64) -> Result<(), Failure> {
        let first = !core::mem::replace(&mut self.lent, true);
        if !first {
            release(memory);
            return Err(Failure::Refused);
        }
        let mapped = Lent::map(memory).filter(|buffer| buffer.bytes() >= MAX_BYTES as u64);
        self.buffer = Some(mapped.ok_or(Failure::Refused)?);
        Ok(())
    }

    fn answer(
        &mut self,
        disk: &mut impl Disk,
        header: (&Header, u32),
        carried: bool,
        request: Request<'_>,
    ) {
        let failed = |failure: Failure| Err(failure.value());
        let mut data = [0; MAX_BYTES];
        match adkos_serve::block::answer(disk, self.buffer.as_ref(), carried, request, &mut data) {
            Answer::Lend(memory) => match self.lend(memory) {
                Ok(()) => self.reply(header, carried, Ok(&BufferResponse::default())),
                Err(failure) => self.reply::<u32>(header, carried, failed(failure)),
            },
            Answer::Size(sectors) => {
                self.reply(
                    header,
                    carried,
                    Ok(&SizeResponse::default().with_sectors(sectors)),
                );
            }
            Answer::Read(read) => {
                self.reply(
                    header,
                    carried,
                    Ok(&ReadResponse::default().with_data(Bytes(read))),
                );
            }
            Answer::Written => self.reply(header, carried, Ok(&WriteResponse::default())),
            Answer::Flushed => self.reply(header, carried, Ok(&FlushResponse::default())),
            Answer::Identity(identity) => {
                let response = IdentityResponse::default()
                    .with_model(Bytes(identity.model()))
                    .with_serial(Bytes(identity.serial()))
                    .with_bus(identity.bus);
                self.reply(header, carried, Ok(&response));
            }
            Answer::Failed(failure) => self.reply::<u32>(header, carried, failed(failure)),
            Answer::Unknown => {
                self.reply::<u32>(header, carried, Err(status::UNKNOWN_METHOD));
            }
        }
    }

    /// The levels of `protocol` this client may speak, if any.
    fn speaks(&self, protocol: u32) -> Option<Speaks<'static>> {
        match protocol {
            PROTOCOL => Some(speaks::<SINCE>()),
            block_queue::PROTOCOL => self
                .queue
                .as_ref()
                .map(|_| block_queue::speaks::<{ block_queue::SINCE }>()),
            _ => None,
        }
    }

    fn answer_queue(
        &mut self,
        disk: &mut impl Disk,
        header: (&Header, u32),
        carried: bool,
        request: block_queue::Request,
    ) {
        let Some(queue) = &mut self.queue else {
            return;
        };
        let refused = || Err(block_queue::Failure::Refused.value());
        match queue.answer(disk, carried, request) {
            Queued::Described(description) => {
                let response = block_queue::DescribeResponse::default();
                self.reply(header, carried, Ok(&response.with_description(description)));
            }
            Queued::Identity(identity) => {
                let response = block_queue::IdentityResponse::default()
                    .with_model(Bytes(identity.model()))
                    .with_serial(Bytes(identity.serial()));
                self.reply(header, carried, Ok(&response));
            }
            Queued::Lend(memory) => {
                let region = Lent::map(memory).and_then(|lent| queue.lend(lent).ok());
                let response = block_queue::LendResponse::default();
                match region.map(|region| response.with_region(region)) {
                    Some(response) => self.reply(header, carried, Ok(&response)),
                    None => self.reply::<u32>(header, carried, refused()),
                }
            }
            Queued::Done => {
                self.reply(header, carried, Ok(&block_queue::WriteResponse::default()));
            }
            Queued::Failed(failure) => self.reply::<u32>(header, carried, Err(failure.value())),
            Queued::Unknown => self.reply::<u32>(header, carried, Err(status::UNKNOWN_METHOD)),
        }
    }
}

#[expect(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "at most MAX_SECTORS sectors and a 32-byte label, both inside `first`"
)]
fn announce(disk: &mut impl Disk, name: &str, console: u64) -> Option<()> {
    let sectors = disk.sectors();
    let mut first = [0; MAX_BYTES];
    let probe = usize::try_from(sectors).map_or(MAX_SECTORS, |all| all.min(MAX_SECTORS));
    if sectors == 0 {
        return None;
    }
    disk.transfer(false, 0, &mut first[..probe * SECTOR]).ok()?;
    let label = first
        .iter()
        .take_while(|byte| byte.is_ascii_graphic())
        .take(32)
        .count();
    let mut line = Text::<160>::new();
    let shown = core::str::from_utf8(&first[..label]).unwrap_or_default();
    write!(line, "{name} ok sectors={sectors} first={shown}").ok()?;
    if let Some(identity) = disk.identity() {
        let model = core::str::from_utf8(identity.model()).unwrap_or_default();
        let serial = core::str::from_utf8(identity.serial_end()).unwrap_or_default();
        let cache = cache_name(disk.cached());
        write!(line, " serial={serial} cache={cache} model={model}").ok()?;
    }
    super::write(console, line.as_bytes()).ok().map(drop)
}

/// Serves the block protocol to `client` until it hangs up. A client
/// that misbehaves gets refusals or no answer; the driver keeps going.
pub fn serve(disk: &mut impl Disk, name: &str, console: u64, client: u64) -> u64 {
    if disk.sectors() == 0 {
        return 3;
    }
    if announce(disk, name, console).is_none() {
        return 4;
    }
    let mut server = Server::new(client);
    let mut received = [0; MAX_MESSAGE];
    loop {
        match wait(client, &mut received) {
            Ok((len, moved)) => server.answer(disk, received.get(..len), moved),
            Err(Error::PeerClosed | Error::BadHandle) => return 0,
            Err(_) => return 5,
        }
    }
}

/// One client of a driver that also waits for other things, so it takes
/// the client's messages one at a time.
#[derive(Debug)]
pub struct Server {
    peer: Peer,
    session: protocol::Session,
}

impl Server {
    #[must_use]
    pub fn new(client: u64) -> Self {
        protocol::limit(client, MESSAGE_HANDLES);
        Self {
            peer: Peer {
                channel: client,
                lane: None,
                buffer: None,
                queue: Some(Queue::default()),
                inline: false,
                lent: false,
            },
            session: protocol::Session::default(),
        }
    }

    /// A server that maps no memory of the client's, refusing its lane,
    /// its buffer and `block_queue`, for a client less trusted than the server: a client
    /// that lends memory can take it back while the server uses it
    /// ([`Client::inline`]).
    #[must_use]
    pub fn inline(client: u64) -> Self {
        let mut server = Self::new(client);
        (server.peer.inline, server.peer.lent) = (true, true);
        server.peer.queue = None;
        server
    }

    /// Answers `message`, received on the client's channel with the handle
    /// `moved`; a message cut short (`None`) is dropped. A lane is the first that a
    /// client opens, so with another it started again, and what the one before
    /// lent is dropped.
    pub fn answer(&mut self, disk: &mut impl Disk, message: Option<&[u8]>, moved: Option<u64>) {
        let drop_moved = || {
            if let Some(moved) = moved {
                release(moved);
            }
        };
        let Some(message) = message else {
            return drop_moved();
        };
        let mut taken = [0; MESSAGE];
        let (bytes, carried) = match Bell::read(message, moved) {
            Some(Bell::Open(memory)) => {
                if self.peer.inline {
                    release(memory);
                } else {
                    *self = Self::new(self.peer.channel);
                    self.peer.lane = Lane::accept(memory).ok();
                }
                return;
            }
            Some(Bell::Kick) => match self
                .peer
                .lane
                .as_ref()
                .and_then(|lane| lane.take(&mut taken))
            {
                Some(bytes) => (bytes, true),
                None => return,
            },
            None => (message, false),
        };
        let decoded = Header::decode(bytes)
            .ok()
            .filter(|(header, _)| header.kind == Kind::Request)
            .and_then(|(header, body)| Some((header, body, self.peer.speaks(header.protocol)?)));
        let Some((header, body, speaks)) = decoded else {
            return drop_moved();
        };
        let channel = self.peer.channel;
        let level = if carried {
            self.session
                .speak(speaks)
                .inspect_err(|code| self.peer.reply::<u32>((&header, 0), carried, Err(*code)))
                .ok()
        } else {
            protocol::accept(channel, &mut self.session, &header, body, speaks).unwrap_or(None)
        };
        let Some(level) = level else {
            return drop_moved();
        };
        let from = (&header, level);
        let answered = if header.protocol == PROTOCOL {
            Request::decode(&header, body, moved.as_slice(), level)
                .map(|request| self.peer.answer(disk, from, carried, request))
        } else {
            block_queue::Request::decode(&header, body, moved.as_slice(), level)
                .map(|request| self.peer.answer_queue(disk, from, carried, request))
        };
        match answered {
            Ok(()) => {}
            Err(failed) => {
                drop_moved();
                let code = if failed == adkos_wire::Error::Method {
                    status::UNKNOWN_METHOD
                } else {
                    status::BAD_MESSAGE
                };
                self.peer.reply::<u32>((&header, level), carried, Err(code));
            }
        }
    }
}
