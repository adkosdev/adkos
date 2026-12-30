//! Attack: pending COB-3, logic moved to libraries with host tests, fuzz and
//! mutants

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;
use core::fmt::Write;

use adkos_crypto::Secret;
use adkos_fs::v7::Block;
use adkos_protocols::file::{self, Request};
use adkos_protocols::{directory, sealed};
use adkos_serve::file::{self as serve, Reply};
use adkos_serve::sealed::SealedMemory;
use adkos_user::driver::{Failure, Step, report};
use adkos_user::lent_files::LentFiles;
use adkos_user::protocol::{self, Beside, patience};
use adkos_user::volume_mount::{
    self, New, NotReplaced, Opened, Part, Settled, System, Users, Volume, open,
};
use adkos_user::{
    FOREVER, MAX_MESSAGE, Shared, Text, block, clock, disk_parts, entropy, fill, headers, log,
    release, volume, wait, wait_any, write,
};
use adkos_vault::header::disk::{self, Held};
use adkos_wire::{self as wire, Bytes, Handle, status};

adkos_user::entry!(main);

const CONSOLE: u64 = 0;
const SHELL: u64 = 1;
const FIRST_DISK: u64 = 2;
const MAX_DISKS: u64 = 4;
/// Milliseconds until a client that had no room for an event is told again.
const TELL_AGAIN: u64 = 100;
type Disk = disk_parts::Span<block::Client>;
type Staging = disk_parts::Staging<block::Client>;
/// The place of a disk that holds something, its two parts and what it holds.
type Found = (u64, Disk, Option<Staging>, Held);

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
            Some(header) => Some(changed(header.raw(), answer.length, answer.place)?),
            None => None,
        };
        let settled = Settled {
            header,
            epoch: answer.epoch,
            adopt: answer.adopt,
        };
        Some(Opened {
            key: Secret::new(answer.key.0.try_into().ok()?),
            settled: (!answer.reseal).then_some(settled),
        })
    }

    fn reseal(&mut self) -> Option<Settled> {
        let request = volume::Request::Reseal(volume::ResealRequest::default());
        let (mut buffer, mut slot) = ([0; MAX_MESSAGE], 0);
        let answer: volume::ResealResponse = self.ask(&request, (&mut buffer, &mut slot))?;
        Some(Settled {
            header: Some(changed(answer.header.raw(), answer.length, answer.place)?),
            epoch: answer.epoch,
            adopt: answer.adopt,
        })
    }

    fn adopt(&mut self) -> bool {
        let request = volume::Request::Adopt(volume::AdoptRequest::default());
        let (mut buffer, mut slot) = ([0; MAX_MESSAGE], 0);
        let answer: Option<volume::AdoptResponse> = self.ask(&request, (&mut buffer, &mut slot));
        answer.is_some()
    }

    fn only_read(&mut self, kept: bool) -> bool {
        let request = volume::Request::OnlyRead(volume::OnlyReadRequest::default().with_kept(kept));
        let (mut buffer, mut slot) = ([0; MAX_MESSAGE], 0);
        let answer: Option<volume::OnlyReadResponse> = self.ask(&request, (&mut buffer, &mut slot));
        answer.is_some()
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

/// The header of `length` bytes in `memory`, with the copy it goes in first.
fn changed(memory: u64, length: u32, place: u8) -> Option<(usize, Vec<u8>)> {
    let [header, _] = headers::take(memory, [length, 0])?;
    Some((usize::from(place), header))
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
        Ok(Some((files, staging))) => serve(files, [SHELL, users], staging),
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
///
/// # Errors
///
/// When there is no memory to open the channel to its driver, which says nothing
/// of what the disk holds.
fn look_at(index: u64, token: u64) -> Result<Option<Found>, Failure> {
    let client = match block::Client::open(FIRST_DISK.saturating_add(index)) {
        Err(error) if error == adkos_user::Error::NoMemory => return Err(error).step("memory"),
        opened => opened.ok(),
    };
    let known = client.and_then(|client| client.sectors().map(|sectors| (client, sectors)));
    Ok(known.and_then(|(client, sectors)| {
        let (mut disk, staging) = disk_parts::split(client, sectors, token, &Kernel);
        let held = disk::find(&mut disk)?;
        Some((index, disk, staging, held))
    }))
}

/// Mounts the first disk with an encrypted volume, after confirming a trial
/// base slot, with `users`' client of that disk's staging partition on
/// `staging_channel`. Disks without a volume are skipped, and only the first
/// volume is asked for, so none after a disk that there was no memory to look at:
/// when it does not mount, `files` says why and ends,
/// which closes its channel and ends the wait of `users`, and `users` then
/// refuses to open the disk. Kept out of `main` so its frame
/// is gone while `files` serves.
fn mount_first(
    disks: u64,
    token: u64,
    (users, staging_channel): (u64, u64),
) -> Result<Option<Mounted>, ()> {
    let looks = (0..disks.min(MAX_DISKS))
        .map(|index| protocol::within(patience::LOOK, || look_at(index, token)));
    let (found, unseen) = volume_mount::before_unseen(looks);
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
        let mut files = match open(disk, &held, &mut owner, &Kernel) {
            Ok(files) => files,
            Err(refusal) => {
                log(CONSOLE, refusal);
                return Err(());
            }
        };
        let mut line = Text::<128>::new();
        let is_new = held == Held::Scratch;
        let blocks = files.superblock().map_or(0, |known| known.space.blocks());
        if write!(
            line,
            "files ok disk={index} lost={} blocks={blocks} formatted={}",
            files.lost(),
            if is_new { "yes" } else { "no" },
        )
        .is_err()
            || write(CONSOLE, line.as_bytes()).is_err()
        {
            return Err(());
        }
        return Ok(Some((files, staging)));
    }
    unseen.map_or(Ok(None), |failure| {
        report(CONSOLE, "files", failure);
        Err(())
    })
}

/// Shared memory readers lend with `map`, which files writes through its handle.
struct Lent;

impl serve::LentMemory for Lent {
    fn write(&mut self, into: u64, offset: u64, bytes: &[u8]) -> bool {
        fill(into, offset, bytes).is_ok()
    }
}

impl SealedMemory for Lent {
    fn read(&mut self, from: u64, blocks: &mut [Block]) -> bool {
        let bytes = blocks.as_flattened_mut();
        Shared::map_lent(from).is_ok_and(|memory| memory.read_bytes(0, bytes) == bytes.len())
    }
}

/// The mounted file system, and `users`' client of the staging partition
/// of its disk.
type Mounted = (Volume<Disk>, Option<StagingClient>);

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
/// either closes its channel, directories and files to them and to whoever got a
/// channel from the shell, and the block protocol on the staging partition to
/// `users` while that channel lasts. A message that cannot be read, or an
/// answer its client has no room for, is dropped.
fn serve(mut files: Volume<Disk>, clients: [u64; 2], mut staging: Option<StagingClient>) -> u64 {
    let mut request = [0; MAX_MESSAGE];
    let mut data = [0; file::MAX_DATA];
    let mut listed = Vec::new();
    let mut sessions = [protocol::Session::default(); 2];
    let mut keyed = protocol::Session::default();
    let mut lent = LentFiles::new(clients[0], clients[1]);
    let mut last = 0;
    loop {
        let until = if lent.tell() {
            FOREVER
        } else {
            clock().saturating_add(TELL_AGAIN)
        };
        let known = clients.iter().copied();
        let known = known.chain(staging.as_ref().map(|staging| staging.channel));
        let mut channels: Vec<_> = known.chain(lent.others()).collect();
        channels.sort_unstable_by_key(|channel| (*channel <= last, *channel));
        let client = match wait_any(&channels, until).map(|ready| channels.get(ready)) {
            Ok(Some(client)) => *client,
            Err(adkos_user::Error::TimedOut) => continue,
            _ => return 0,
        };
        last = client;
        if let Some(served) = &mut staging
            && client == served.channel
        {
            if !served.answer(&mut request) {
                release(client);
                staging = None;
            }
            continue;
        }
        let known = clients.iter().zip(&mut sessions);
        let known = known.into_iter().find(|(known, _)| **known == client);
        let (header, body, moved) = match protocol::receive_message(client, &mut request) {
            Ok(message) => message,
            Err(adkos_user::Error::PeerClosed) if known.is_none() => {
                lent.close(&mut files, client);
                continue;
            }
            Err(adkos_user::Error::PeerClosed) => return 0,
            Err(_) => continue,
        };
        let owner = client == clients[1];
        let message = (&header, body, moved);
        let is_directory = header.protocol == directory::PROTOCOL;
        let Some((_, session)) = known.filter(|_| !is_directory) else {
            let sent = lent.answer(&mut files, client, message);
            if sent == Err(adkos_user::Error::PeerClosed) {
                lent.close(&mut files, client);
            }
            continue;
        };
        let sent = if owner && header.protocol == sealed::PROTOCOL {
            reply_sealed(&mut files, (client, &mut keyed), message)
        } else {
            let buffers = (&mut data, &mut listed);
            reply_to(&mut files, (client, owner, session), message, buffers)
        };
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
    files: &mut Volume<Disk>,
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
            let reply = serve::answer(files, &mut Lent, owner, &request, data, listed);
            if header.transaction == 0 {
                return Ok(());
            }
            send(client, header, reply)
        }
        Err(_) if header.transaction == 0 => return Ok(()),
        Err(error) => refuse(client, header, error, level),
    };
    sent.map(drop)
}

/// Answers one message of the sealed protocol from the users service, the only
/// one it is served to.
fn reply_sealed(
    files: &mut Volume<Disk>,
    (client, session): (u64, &mut protocol::Session),
    (header, body, moved): (&wire::Header, &[u8], Option<u64>),
) -> Result<(), adkos_user::Error> {
    if header.kind != wire::Kind::Request {
        return Ok(());
    }
    let levels = protocol::Speaks::levels(sealed::SINCE, sealed::SINCE);
    let Some(level) = protocol::accept(client, session, header, body, levels)? else {
        return Ok(());
    };
    let request = sealed::Request::decode(header, body, moved.as_slice(), level);
    if header.transaction == 0 {
        return Ok(());
    }
    let sent = match request {
        Ok(sealed::Request::Headers(_)) => send_headers(files, client, header),
        Ok(sealed::Request::ReplaceHeader(request)) => {
            let stored = replace_header(files, &request);
            let result = stored.as_ref().map_err(|failure| failure.value());
            protocol::answer(client, header, result, level)
        }
        Ok(request) => protocol::send_with(client, |bytes, _| {
            let asked = (header, &request);
            adkos_serve::sealed::answer(files, &mut Lent, asked, bytes).map(|len| (len, 0))
        }),
        Err(error) => refuse(client, header, error, level),
    };
    sent.map(drop)
}

/// Answers with the copies of the volume's header that the disk holds.
fn send_headers(
    files: &mut Volume<Disk>,
    client: u64,
    header: &wire::Header,
) -> Result<u64, adkos_user::Error> {
    let len = |copy: &Vec<u8>| u32::try_from(copy.len()).ok();
    let partition = files.device().part().bytes();
    let lent = volume_mount::headers(files)
        .ok_or(sealed::Failure::Device)
        .and_then(|[first, second]| {
            let lens = len(&first).zip(len(&second));
            let copies = headers::lend([&first, &second]);
            copies.zip(lens).ok_or(sealed::Failure::BadMemory)
        });
    let (copies, (first, second)) = match lent {
        Ok(lent) => lent,
        Err(failure) => {
            let failure = Err(failure.value());
            return protocol::answer::<u32>(client, header, failure, sealed::SINCE);
        }
    };
    let response = sealed::HeadersResponse::default()
        .with_copies(Handle::new(copies))
        .with_first(first)
        .with_second(second)
        .with_partition(partition);
    protocol::answer(client, header, Ok(&response), sealed::SINCE).inspect_err(|_| release(copies))
}

/// Stores the header that `request` carries, whose memory the caller closes.
fn replace_header(
    files: &mut Volume<Disk>,
    request: &sealed::ReplaceHeaderRequest,
) -> Result<sealed::ReplaceHeaderResponse, sealed::Failure> {
    let [stored, _] = headers::read(request.header.raw(), [request.length, 0])
        .ok_or(sealed::Failure::BadMemory)?;
    match volume_mount::replace_header(files, request.place, &stored, &Kernel) {
        Ok(()) => Ok(sealed::ReplaceHeaderResponse::default()),
        Err(NotReplaced::BadHeader) => Err(sealed::Failure::BadHeader),
        Err(NotReplaced::Device) => Err(sealed::Failure::Device),
    }
}

/// Answers a request that does not decode.
fn refuse(
    client: u64,
    header: &wire::Header,
    error: wire::Error,
    level: u32,
) -> Result<u64, adkos_user::Error> {
    let status = match error {
        wire::Error::Method => status::UNKNOWN_METHOD,
        _ => status::BAD_MESSAGE,
    };
    protocol::answer::<u32>(client, header, Err(status), level)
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
