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
use adkos_protocols::sealed;
use adkos_serve::NO_DATE;
use adkos_serve::sealed::SealedMemory;
use adkos_user::driver::{Failure, Step, report};
use adkos_user::lent_files::{self, LentFiles};
use adkos_user::protocol::{self, Beside, patience};
use adkos_user::time::{self, Dates};
use adkos_user::volume_mount::{
    self, New, NotReplaced, Opened, Part, Settled, System, Users, Volume, open,
};
use adkos_user::{
    FOREVER, MAX_MESSAGE, Shared, Text, block, clock, disk_parts, entropy, fill, headers, log,
    release, volume, wait, wait_any, write,
};
use adkos_vault::header::disk::{self, Held};
use adkos_wire::{self as wire, Handle, status};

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
#[derive(Clone, Copy)]
struct Kernel(Option<Dates>);

impl System for Kernel {
    fn random(&self, bytes: &mut [u8]) -> bool {
        entropy(bytes).is_ok()
    }

    fn date(&self) -> u64 {
        self.0.map_or(NO_DATE, Dates::now)
    }

    fn say(&self, line: &[u8]) {
        log(CONSOLE, line);
    }
}

/// The dates by the time service on `channel`.
fn dates(channel: u64) -> Option<Dates> {
    let reading = time::read(channel).ok();
    if reading.is_none() {
        log(
            CONSOLE,
            b"files was not told the time, so no date is right until it is",
        );
    }
    reading.map(Dates)
}

fn no_failure(_: u32) -> Option<()> {
    None
}

fn main(argument: u64) -> u64 {
    let disks = argument & 0xff;
    let token = argument >> 8;
    let users = FIRST_DISK.saturating_add(disks);
    let staging_channel = users.saturating_add(1);
    let time = staging_channel.saturating_add(1);
    let kernel = Kernel(dates(time));
    match mount_first(disks, token, (users, staging_channel), &kernel) {
        Ok(Some((files, staging))) => serve(files, [SHELL, users], staging, (time, kernel)),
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
fn look_at(index: u64, token: u64, kernel: &Kernel) -> Result<Option<Found>, Failure> {
    let client = match block::Client::open(FIRST_DISK.saturating_add(index)) {
        Err(error) if error == adkos_user::Error::NoMemory => return Err(error).step("memory"),
        opened => opened.ok(),
    };
    let known = client.and_then(|client| client.sectors().map(|sectors| (client, sectors)));
    Ok(known.and_then(|(client, sectors)| {
        let (mut disk, staging) = disk_parts::split(client, sectors, token, kernel);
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
    kernel: &Kernel,
) -> Result<Option<Mounted>, ()> {
    let looks = (0..disks.min(MAX_DISKS))
        .map(|index| protocol::within(patience::LOOK, || look_at(index, token, kernel)));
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
        let mut files = match open(disk, &held, &mut owner, kernel) {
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

/// Shared memory that `users` lends for whole blocks.
struct Lent;

impl SealedMemory for Lent {
    fn write(&mut self, into: u64, offset: u64, bytes: &[u8]) -> bool {
        fill(into, offset, bytes).is_ok()
    }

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

/// `users` also speaks `sealed` on its channel.
const _: () = assert!(sealed::MESSAGE_HANDLES <= lent_files::MESSAGE_HANDLES);

/// The time service on `channel` tells that the time changed: dates go by the new
/// one, or by the old if it does not answer. False once the channel failed.
fn hears_the_time(channel: u64, kernel: &mut Kernel) -> bool {
    let told = protocol::receive_message(channel, &mut [0; MAX_MESSAGE])
        .map(|(_, _, moved)| moved.into_iter().for_each(release));
    if told == Err(adkos_user::Error::PeerClosed) {
        return false;
    }
    if let Some(dates) = dates(channel) {
        *kernel = Kernel(Some(dates));
    }
    true
}

/// Serves directories and files to the shell and `users` on `clients`, until
/// either closes its channel, and to whoever got a channel from them, the sealed
/// protocol to `users`, and to it too the block protocol on the staging
/// partition while that channel lasts. `time` tells when
/// the time changes, which is heard before all others. A message that cannot be read, or an
/// answer its client has no room for, is dropped.
fn serve(
    mut files: Volume<Disk>,
    clients: [u64; 2],
    mut staging: Option<StagingClient>,
    (time, mut kernel): (u64, Kernel),
) -> u64 {
    for client in clients {
        protocol::limit(client, lent_files::MESSAGE_HANDLES);
    }
    let mut request = [0; MAX_MESSAGE];
    let mut keyed = protocol::Session::default();
    let mut lent = LentFiles::new(clients[0], clients[1]);
    let mut last = 0;
    let mut time = Some(time);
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
        channels.splice(..0, time);
        let client = match wait_any(&channels, until).map(|ready| channels.get(ready)) {
            Ok(Some(client)) => *client,
            Err(adkos_user::Error::TimedOut) => continue,
            _ => return 0,
        };
        if time == Some(client) {
            if !hears_the_time(client, &mut kernel) {
                release(client);
                time = None;
            }
            continue;
        }
        last = client;
        let now = kernel.date();
        if let Some(served) = &mut staging
            && client == served.channel
        {
            if !served.answer(&mut request) {
                release(client);
                staging = None;
            }
            continue;
        }
        let sent = match protocol::receive_message(client, &mut request) {
            Ok((header, body, moved)) => {
                let message = (&header, body, moved);
                if client == clients[1] && header.protocol == sealed::PROTOCOL {
                    let sent = reply_sealed(&mut files, (client, &mut keyed), message, kernel);
                    moved.into_iter().for_each(release);
                    sent
                } else {
                    lent.answer(&mut files, (client, now), message)
                }
            }
            Err(error) => Err(error),
        };
        if sent == Err(adkos_user::Error::PeerClosed) {
            if clients.contains(&client) {
                return 0;
            }
            lent.close(&mut files, (client, now));
        }
    }
}

/// Answers one message of the sealed protocol from the users service, the only
/// one it is served to.
fn reply_sealed(
    files: &mut Volume<Disk>,
    (client, session): (u64, &mut protocol::Session),
    (header, body, moved): (&wire::Header, &[u8], Option<u64>),
    kernel: Kernel,
) -> Result<(), adkos_user::Error> {
    if header.kind != wire::Kind::Request {
        return Ok(());
    }
    let levels = sealed::speaks::<{ sealed::SINCE }>();
    let Some(level) = protocol::accept(client, session, header, body, levels)? else {
        return Ok(());
    };
    let request = sealed::Request::decode(header, body, moved.as_slice(), level);
    if header.transaction == 0 {
        return Ok(());
    }
    let sent = match request {
        Ok(sealed::Request::Headers(_)) => send_headers(files, client, (header, level)),
        Ok(sealed::Request::ReplaceHeader(request)) => {
            let stored = replace_header(files, &request, kernel);
            let result = stored.as_ref().map_err(|failure| failure.value());
            protocol::answer(client, header, result, level)
        }
        Ok(request) => protocol::send_with(client, |bytes, _| {
            let asked = (header, &request, kernel.date());
            adkos_serve::sealed::answer(files, &mut Lent, asked, (level, bytes)).map(|len| (len, 0))
        }),
        Err(error) => refuse(client, header, error, level),
    };
    sent.map(drop)
}

/// Answers with the copies of the volume's header that the disk holds.
fn send_headers(
    files: &mut Volume<Disk>,
    client: u64,
    (header, level): (&wire::Header, u32),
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
            return protocol::answer::<u32>(client, header, failure, level);
        }
    };
    let response = sealed::HeadersResponse::default()
        .with_copies(Handle::new(copies))
        .with_first(first)
        .with_second(second)
        .with_partition(partition);
    protocol::answer(client, header, Ok(&response), level).inspect_err(|_| release(copies))
}

/// Stores the header that `request` carries, whose memory the caller closes.
fn replace_header(
    files: &mut Volume<Disk>,
    request: &sealed::ReplaceHeaderRequest,
    kernel: Kernel,
) -> Result<sealed::ReplaceHeaderResponse, sealed::Failure> {
    let [stored, _] = headers::read(request.header.raw(), [request.length, 0])
        .ok_or(sealed::Failure::BadMemory)?;
    match volume_mount::replace_header(files, request.place, &stored, &kernel) {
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
