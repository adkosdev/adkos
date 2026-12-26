//! Attack: pending COB-3, logic moved to libraries with host tests, fuzz and
//! mutants

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::rc::Rc;
use alloc::vec::Vec;
use core::fmt::Write;

use adkos_crypto::Secret;
use adkos_fs::{BLOCK, Device, Fs};
use adkos_protocols::file::{self, Request};
use adkos_serve::block::Window;
use adkos_serve::file::{self as serve, Reply};
use adkos_user::protocol::{self, Beside, patience};
use adkos_user::volume_mount::{New, Opened, Part, System, Users, Volume, open};
use adkos_user::{
    FOREVER, MAX_MESSAGE, Text, block, entropy, fill, headers, log, release, volume, wait,
    wait_any, write,
};
use adkos_vault::header::disk::{self, Held};
use adkos_wire::{self as wire, Bytes, Handle, status};

adkos_user::entry!(main);

const CONSOLE: u64 = 0;
const SHELL: u64 = 1;
const FIRST_DISK: u64 = 2;
const MAX_DISKS: u64 = 4;
const _: () = assert!(disk::UNIT.is_multiple_of(BLOCK));
const BLOCK_BYTES: u64 = BLOCK as u64;
/// The most bytes one transfer moves.
const PIECE: usize = block::MAX_SECTORS * BLOCK;

/// The part of a disk `files` serves: the whole disk, or the data
/// partition of an installed one. Blocks count from `start`, and none at or
/// past `len` is reached.
struct Disk {
    client: Rc<block::Client>,
    start: u64,
    len: u64,
}

impl Disk {
    /// The disk block of the `count` blocks from `block`, when they lie
    /// inside.
    fn place(&self, block: u64, count: usize) -> Option<u64> {
        let end = block.checked_add(u64::try_from(count).ok()?)?;
        if end > self.len {
            return None;
        }
        self.start.checked_add(block)
    }

    fn transfer(&mut self, write: bool, block: u64, data: &mut [u8]) -> bool {
        self.place(block, data.len() / BLOCK)
            .is_some_and(|at| self.client.transfer(write, at, data))
    }
}

impl Device for Disk {
    fn read(&mut self, block: u64, data: &mut [u8; BLOCK]) -> bool {
        self.transfer(false, block, data)
    }

    fn write(&mut self, block: u64, data: &[u8; BLOCK]) -> bool {
        let mut copy = *data;
        self.transfer(true, block, &mut copy)
    }

    fn read_blocks(&mut self, block: u64, data: &mut [[u8; BLOCK]]) -> bool {
        data.chunks_mut(block::MAX_SECTORS)
            .zip((block..).step_by(block::MAX_SECTORS))
            .all(|(chunk, first)| self.transfer(false, first, chunk.as_flattened_mut()))
    }

    fn flush(&mut self) -> bool {
        self.client.flush()
    }
}

impl Part for Disk {
    fn bytes(&self) -> u64 {
        self.len.saturating_mul(BLOCK_BYTES)
    }
}

/// The header's copies go through whole blocks, as [`disk::UNIT`] is.
impl disk::Disk for Disk {
    fn read(&mut self, offset: u64, data: &mut [u8]) -> bool {
        self.read_blocks(offset / BLOCK_BYTES, data.as_chunks_mut().0)
    }

    fn write(&mut self, offset: u64, data: &[u8]) -> bool {
        let mut piece = Vec::with_capacity(PIECE);
        data.chunks(PIECE)
            .zip((offset / BLOCK_BYTES..).step_by(block::MAX_SECTORS))
            .all(|(chunk, at)| {
                piece.clear();
                piece.extend_from_slice(chunk);
                self.transfer(true, at, &mut piece)
            })
    }

    fn flush(&mut self) -> bool {
        self.client.flush()
    }
}

/// A disk seen by the GPT reader, before [`prepare`] narrows it.
struct Whole<'a>(&'a mut Disk);

impl adkos_gpt::Disk for Whole<'_> {
    fn read(&mut self, block: u64, data: &mut [u8]) -> bool {
        let mut whole = [0; BLOCK];
        data.chunks_mut(BLOCK).zip(block..).all(|(chunk, at)| {
            self.0.read(at, &mut whole) && {
                for (byte, &read) in chunk.iter_mut().zip(&whole) {
                    *byte = read;
                }
                true
            }
        })
    }

    fn write(&mut self, block: u64, data: &[u8]) -> bool {
        let mut whole = [0; BLOCK];
        data.chunks(BLOCK).zip(block..).all(|(chunk, at)| {
            whole.fill(0);
            for (byte, &written) in whole.iter_mut().zip(chunk) {
                *byte = written;
            }
            self.0.write(at, &whole)
        })
    }

    fn flush(&mut self) -> bool {
        self.0.client.flush()
    }

    fn last_block(&self) -> u64 {
        self.0.len.saturating_sub(1)
    }
}

/// A disk's client as the block protocol serves it, shared with the
/// volume on the same disk.
struct Served {
    client: Rc<block::Client>,
    sectors: u64,
}

impl adkos_serve::block::Disk for Served {
    fn sectors(&self) -> u64 {
        self.sectors
    }

    fn transfer(
        &mut self,
        write: bool,
        sector: u64,
        data: &mut [u8],
    ) -> Result<(), adkos_user::Error> {
        if self.client.transfer(write, sector, data) {
            Ok(())
        } else {
            Err(adkos_user::Error::PeerClosed)
        }
    }

    fn flush(&mut self) -> Result<(), adkos_user::Error> {
        if self.client.flush() {
            Ok(())
        } else {
            Err(adkos_user::Error::PeerClosed)
        }
    }
}

/// The staging partition of an installed disk, which `files` serves to
/// `users` alone as a disk of its own ([installer](../../../docs/installer.md#staging)).
type Staging = Window<Served>;

/// Confirms a trial base slot and narrows `disk` to its data partition,
/// when the disk holds a GPT ([installer](../../../docs/installer.md));
/// answers its staging partition, when it has one beside the data
/// partition, which no other partition overlaps.
fn prepare(disk: &mut Disk, token: u64) -> Option<Staging> {
    let mut buffer = alloc::vec![0; adkos_gpt::TABLE_BUFFER];
    let sectors = disk.len;
    let mut whole = Whole(disk);
    let mut table = adkos_gpt::Table::load(&mut whole, &mut buffer)?;
    if confirm(&mut table, &mut whole, token).is_err() {
        log(CONSOLE, b"files cannot confirm the base slot");
    }
    let data = table.sole(adkos_gpt::DATA)?;
    (disk.start, disk.len) = (data.first, blocks(data));
    let staging = table.sole(adkos_gpt::STAGING)?;
    let served = Served {
        client: Rc::clone(&disk.client),
        sectors,
    };
    Some(Window {
        disk: served,
        first: staging.first,
        sectors: blocks(staging),
    })
}

/// How many blocks `partition` spans.
fn blocks(partition: adkos_gpt::Partition) -> u64 {
    partition
        .last
        .saturating_sub(partition.first)
        .saturating_add(1)
}

fn confirm(table: &mut adkos_gpt::Table, whole: &mut Whole, token: u64) -> Result<(), ()> {
    let Some((index, attributes)) = table.confirmation(token) else {
        return Ok(());
    };
    let mut line = Text::<64>::new();
    if !table.set(whole, index, attributes)
        || !whole.0.client.flush()
        || write!(line, "files confirmed base slot {index}").is_err()
    {
        return Err(());
    }
    write(CONSOLE, line.as_bytes()).map(drop).map_err(drop)
}

/// The users service on `channel`, served `staging` while it decides on a
/// volume it opens, as it reads what it staged there
/// ([secure boot](../../../docs/secure-boot.md#enrolment)).
struct Owner<'a> {
    channel: u64,
    staging: Option<&'a mut StagingClient>,
}

impl Owner<'_> {
    /// Sends the `request` for a volume, serving `staging` until the answer
    /// comes.
    fn ask<'b, T: wire::Wire<'b>>(
        &mut self,
        request: &volume::Request,
        answer: (&'b mut [u8; MAX_MESSAGE], &'b mut u64),
    ) -> Option<T> {
        protocol::ask_beside(
            self.channel,
            |call, bytes: &mut [u8], handles: &mut [u64]| {
                request.encode(call, volume::SINCE, bytes, handles)
            },
            answer,
            volume::SINCE,
            no_failure,
            self.staging
                .as_deref_mut()
                .map(|client| client as &mut dyn Beside),
        )
        .ok()
    }
}

impl Users for Owner<'_> {
    fn new_volume(&mut self, partition: u64) -> Option<New> {
        let request = volume::Request::New(volume::NewRequest::default().with_partition(partition));
        let (mut buffer, mut slot) = ([0; MAX_MESSAGE], 0);
        let answer: volume::NewResponse<'_> = self.ask(&request, (&mut buffer, &mut slot))?;
        let [first, finished] =
            headers::take(answer.headers.raw(), [answer.first, answer.finished])?;
        Some(New {
            key: Secret::new(answer.key.0.try_into().ok()?),
            first,
            finished,
            epoch: answer.epoch,
        })
    }

    fn open(&mut self, partition: u64, [first, second]: &[Vec<u8>; 2]) -> Option<Opened> {
        let len = |copy: &Vec<u8>| u32::try_from(copy.len()).ok();
        let request = volume::OpenRequest::default()
            .with_partition(partition)
            .with_first(len(first)?)
            .with_second(len(second)?)
            .with_copies(Handle::new(headers::lend([first, second])?));
        let (mut buffer, mut slot) = ([0; MAX_MESSAGE], 0);
        let request = volume::Request::Open(request);
        let answer: volume::OpenResponse<'_> = self.ask(&request, (&mut buffer, &mut slot))?;
        let header = match answer.header {
            Some(header) => {
                let [header, _] = headers::take(header.raw(), [answer.length, 0])?;
                Some((usize::from(answer.place), header))
            }
            None => None,
        };
        Some(Opened {
            key: Secret::new(answer.key.0.try_into().ok()?),
            header,
            epoch: answer.epoch,
            adopt: answer.adopt,
        })
    }

    fn advance(&mut self, kept: bool) -> Option<u64> {
        let request = volume::Request::Advance(volume::AdvanceRequest::default().with_kept(kept));
        let mut buffer = [0; MAX_MESSAGE];
        let mut slot = 0;
        let answer: volume::AdvanceResponse = protocol::ask(
            self.channel,
            patience::USERS,
            |call, bytes: &mut [u8], handles: &mut [u64]| {
                request.encode(call, volume::SINCE, bytes, handles)
            },
            (&mut buffer, &mut slot),
            volume::SINCE,
            no_failure,
        )
        .ok()?;
        Some(answer.epoch)
    }
}

/// The kernel, and the console.
struct Kernel;

impl System for Kernel {
    fn random(&self, bytes: &mut [u8]) -> bool {
        entropy(bytes).is_ok()
    }

    fn say(&self, line: &[u8]) {
        log(CONSOLE, line);
    }
}

fn no_failure(_: u32) -> Option<()> {
    None
}

fn main(argument: u64) -> u64 {
    let disks = argument & 0xff;
    let token = argument >> 8;
    let users = FIRST_DISK.saturating_add(disks);
    let staging_channel = users.saturating_add(1);
    match mount_first(disks, token, (users, staging_channel)) {
        Ok(Some((fs, staging))) => serve(fs, [SHELL, users], staging),
        Ok(None) => {
            if write(CONSOLE, b"files found no file system").is_err() {
                return 1;
            }
            0
        }
        Err(()) => 1,
    }
}

/// The disk at `index` that holds something, with its staging partition and
/// what it holds, once a trial base slot on it is confirmed.
fn look_at(index: u64, token: u64) -> Option<(u64, Disk, Option<Staging>, Held)> {
    let client = block::Client::open(FIRST_DISK.saturating_add(index)).ok()?;
    let sectors = client.sectors()?;
    let mut disk = Disk {
        client: Rc::new(client),
        start: 0,
        len: sectors,
    };
    let staging = prepare(&mut disk, token);
    let held = disk::find(&mut disk)?;
    Some((index, disk, staging, held))
}

/// Mounts the first disk with an encrypted volume, after confirming a trial
/// base slot, with `users`' client of that disk's staging partition on
/// `staging_channel`. Disks without a volume are skipped, and only the first
/// volume is asked for: when it does not mount, `files` says why and ends,
/// which closes its channel and ends the wait of `users`, and `users` then
/// refuses to open the disk. Kept out of `main` so its frame
/// is gone while `files` serves.
fn mount_first(
    disks: u64,
    token: u64,
    (users, staging_channel): (u64, u64),
) -> Result<Option<Mounted>, ()> {
    let mut found = Vec::new();
    for index in 0..disks.min(MAX_DISKS) {
        found.extend(protocol::within(patience::LOOK, || look_at(index, token)));
    }
    for (index, disk, staging, mut held) in found {
        if held.is_unfinished(disk.bytes()) {
            log(
                CONSOLE,
                b"files found an unfinished setup, starting it again",
            );
            held = Held::Scratch;
        }
        match held {
            Held::Unknown => continue,
            Held::Older => {
                log(
                    CONSOLE,
                    b"files refused an encrypted volume of an older format",
                );
                continue;
            }
            _ => {}
        }
        let mut staging = staging_client(staging_channel, staging);
        let mut owner = Owner {
            channel: users,
            staging: staging.as_mut(),
        };
        let fs = match open(disk, &held, &mut owner, &Kernel) {
            Ok(fs) => fs,
            Err(refusal) => {
                log(CONSOLE, refusal);
                return Err(());
            }
        };
        let mut line = Text::<128>::new();
        let answer = |yes: bool| if yes { "yes" } else { "no" };
        if write!(
            line,
            "files ok disk={index} recovered={} blocks={} formatted={}",
            answer(fs.recovered()),
            fs.blocks(),
            answer(held == Held::Scratch),
        )
        .is_err()
            || write(CONSOLE, line.as_bytes()).is_err()
        {
            return Err(());
        }
        return Ok(Some((fs, staging)));
    }
    Ok(None)
}

/// Shared memory readers lend with `map`, which files writes through its handle.
struct Lent;

impl serve::LentMemory for Lent {
    fn write(&mut self, into: u64, offset: u64, bytes: &[u8]) -> bool {
        fill(into, offset, bytes).is_ok()
    }
}

/// The mounted file system, and `users`' client of the staging partition
/// of its disk.
type Mounted = (Fs<Volume<Disk>>, Option<StagingClient>);

/// `users`' channel to the staging partition.
struct StagingClient {
    channel: u64,
    server: block::Server,
    disk: Staging,
}

/// `users`' client of `staging` on `channel`; the channel is closed when
/// the disk has no staging partition, so `users` is never left waiting.
fn staging_client(channel: u64, staging: Option<Staging>) -> Option<StagingClient> {
    let Some(disk) = staging else {
        release(channel);
        return None;
    };
    Some(StagingClient {
        channel,
        server: block::Server::inline(channel),
        disk,
    })
}

impl StagingClient {
    /// Answers the next message; `false` once the channel failed.
    fn answer(&mut self, buffer: &mut [u8]) -> bool {
        let Ok((len, moved)) = wait(self.channel, buffer) else {
            return false;
        };
        self.server.answer(&mut self.disk, buffer.get(..len), moved);
        true
    }
}

impl Beside for StagingClient {
    fn channel(&self) -> u64 {
        self.channel
    }

    fn serve(&mut self) -> bool {
        let mut buffer = [0; MAX_MESSAGE];
        self.answer(&mut buffer)
    }
}

/// Serves the file protocol to the shell and `users` on `clients` until
/// either closes its channel, and the block protocol on the staging partition
/// to `users` while that channel lasts. A message that cannot be read, or an
/// answer its client has no room for, is dropped.
fn serve(mut fs: Fs<Volume<Disk>>, clients: [u64; 2], mut staging: Option<StagingClient>) -> u64 {
    let mut request = [0; MAX_MESSAGE];
    let mut data = [0; file::MAX_DATA];
    let mut listed = Vec::new();
    let mut sessions = [protocol::Session::default(); 2];
    let mut channels = Vec::from(clients);
    channels.extend(staging.as_ref().map(|staging| staging.channel));
    loop {
        let Ok(ready) = wait_any(&channels, FOREVER) else {
            return 0;
        };
        if ready == clients.len() {
            if let Some(client) = &mut staging
                && !client.answer(&mut request)
            {
                release(client.channel);
                staging = None;
                channels.truncate(clients.len());
            }
            continue;
        }
        if ready >= clients.len() {
            return 0;
        }
        #[expect(
            clippy::indexing_slicing,
            reason = "ready is below clients.len(), and there is a session per client"
        )]
        let (client, session) = (clients[ready], &mut sessions[ready]);
        let (header, body, moved) = match protocol::receive_message(client, &mut request) {
            Ok(message) => message,
            Err(adkos_user::Error::PeerClosed) => return 0,
            Err(_) => continue,
        };
        let owner = client == clients[1];
        let sent = reply_to(
            &mut fs,
            (client, owner, session),
            (&header, body, moved),
            (&mut data, &mut listed),
        );
        if let Some(moved) = moved {
            release(moved);
        }
        if sent == Err(adkos_user::Error::PeerClosed) {
            return 0;
        }
    }
}

/// Answers one message from `client`, which is the users service when
/// `owner`; an error means the answer did not reach it.
fn reply_to(
    fs: &mut Fs<Volume<Disk>>,
    (client, owner, session): (u64, bool, &mut protocol::Session),
    (header, body, moved): (&wire::Header, &[u8], Option<u64>),
    (data, listed): (&mut [u8; file::MAX_DATA], &mut Vec<serve::Listed>),
) -> Result<(), adkos_user::Error> {
    if header.kind != wire::Kind::Request {
        return Ok(());
    }
    let levels = protocol::Speaks::levels(file::SINCE, file::SINCE);
    let Some(level) = protocol::accept(client, session, header, body, levels)? else {
        return Ok(());
    };
    let sent = match Request::decode(header, body, moved.as_slice(), level) {
        Ok(request) => {
            let reply = serve::answer(fs, &mut Lent, owner, &request, data, listed);
            if header.transaction == 0 {
                return Ok(());
            }
            send(client, header, reply)
        }
        Err(_) if header.transaction == 0 => return Ok(()),
        Err(wire::Error::Method) => {
            protocol::answer::<u32>(client, header, Err(status::UNKNOWN_METHOD), file::SINCE)
        }
        Err(_) => protocol::answer::<u32>(client, header, Err(status::BAD_MESSAGE), file::SINCE),
    };
    sent.map(drop)
}

fn send(client: u64, header: &wire::Header, reply: Reply<'_>) -> Result<u64, adkos_user::Error> {
    let level = file::SINCE;
    match reply {
        Reply::Done => protocol::answer(client, header, Ok(&file::NewResponse::default()), level),
        Reply::List(listed, more) => {
            let mut entries = wire::List::default();
            for (name, kind, size) in listed {
                let entry = file::Entry::default()
                    .with_name(wire::Text(name))
                    .with_kind(*kind)
                    .with_size(*size);
                if entries.push(entry).is_err() {
                    break;
                }
            }
            let response = file::ListResponse::default()
                .with_entries(entries)
                .with_more(more);
            protocol::answer(client, header, Ok(&response), level)
        }
        Reply::Get(data) => {
            let response = file::GetResponse::default().with_data(Bytes(data));
            protocol::answer(client, header, Ok(&response), level)
        }
        Reply::Map(size) => {
            let response = file::MapResponse::default().with_size(size);
            protocol::answer(client, header, Ok(&response), level)
        }
        Reply::Failed(failure) => {
            protocol::answer::<u32>(client, header, Err(failure.value()), level)
        }
        Reply::Unknown => {
            protocol::answer::<u32>(client, header, Err(status::UNKNOWN_METHOD), level)
        }
    }
}
