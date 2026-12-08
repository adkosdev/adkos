#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::rc::Rc;
use alloc::vec::Vec;
use core::fmt::Write;

use adkos_crypto::Xts;
use adkos_fs::{BLOCK, Device, Error, Fs, MAX_BLOCKS, SEAL_KEY};
use adkos_proto::file::{self, Request};
use adkos_serve::block::Window;
use adkos_serve::file::{self as serve, Reply};
use adkos_user::protocol::{self, Beside};
use adkos_user::{FOREVER, MAX_MESSAGE, Text, block, close, fill, volume, wait, wait_any, write};
use adkos_vault::area::{self, Kind};
use adkos_wire::{self as wire, Bytes, status};

adkos_user::entry!(main);

const CONSOLE: u64 = 0;
const SHELL: u64 = 1;
const FIRST_DISK: u64 = 2;
const MAX_DISKS: u64 = 4;
const _: () = assert!(area::SECTOR == BLOCK);
const KEY: usize = 64;
const SEAL: &[u8] = b"adkos volume seal";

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
        let _ = write(CONSOLE, b"files cannot confirm the base slot");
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
    if token == 0 {
        return Ok(());
    }
    let trying = table.slots().find_map(|(index, partition)| {
        let slot = adkos_gpt::Slot::from_attributes(partition.attributes);
        (slot.trying && partition.token() == token)
            .then(|| (index, slot.confirmed().attributes(partition.attributes)))
    });
    let Some((index, attributes)) = trying else {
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

struct Volume {
    disk: Disk,
    cipher: Option<Xts>,
    first: u64,
}

impl Volume {
    /// Where the volume's `block` lies on the disk.
    fn on_disk(&self, block: u64) -> Option<u64> {
        block.checked_add(self.first)
    }
}

impl Device for Volume {
    fn read(&mut self, block: u64, data: &mut [u8; BLOCK]) -> bool {
        let read = self
            .on_disk(block)
            .is_some_and(|at| self.disk.read(at, data));
        if let (true, Some(cipher)) = (read, &self.cipher) {
            cipher.decrypt(block, data);
        }
        read
    }

    fn read_blocks(&mut self, block: u64, data: &mut [[u8; BLOCK]]) -> bool {
        let read = self
            .on_disk(block)
            .is_some_and(|at| self.disk.read_blocks(at, data));
        if let (true, Some(cipher)) = (read, &self.cipher) {
            for (index, data) in (block..).zip(data) {
                cipher.decrypt(index, data);
            }
        }
        read
    }

    fn write(&mut self, block: u64, data: &[u8; BLOCK]) -> bool {
        let Some(at) = self.on_disk(block) else {
            return false;
        };
        let Some(cipher) = &self.cipher else {
            return self.disk.write(at, data);
        };
        let mut sealed = *data;
        cipher.encrypt(block, &mut sealed);
        self.disk.write(at, &sealed)
    }

    fn flush(&mut self) -> bool {
        self.disk.flush()
    }
}

/// Asks users for the key of the volume, and for a new volume the header to
/// store in it, with the value of the boot counter, serving it `staging`
/// meanwhile: `users` reads what it staged to decide on a volume it opens
/// ([secure boot](../../../docs/secure-boot.md#enrolment)).
fn ask(
    users: u64,
    request: &volume::Request<'_>,
    staging: Option<&mut StagingClient>,
) -> Option<Answer> {
    let mut buffer = [0; MAX_MESSAGE];
    let mut slot = 0;
    let encode = |bytes: &mut [u8], handles: &mut [u64]| {
        request.encode(protocol::CALL, volume::SINCE, bytes, handles)
    };
    let (key, header, epoch, adopt) = match request {
        volume::Request::New(_) => {
            let answer: volume::NewResponse<'_> = protocol::ask_beside(
                users,
                encode,
                (&mut buffer, &mut slot),
                volume::SINCE,
                no_failure,
                staging.map(|client| client as &mut dyn Beside),
            )
            .ok()?;
            (answer.key.0, answer.header.0, answer.epoch, false)
        }
        volume::Request::Open(_) => {
            let answer: volume::OpenResponse<'_> = protocol::ask_beside(
                users,
                encode,
                (&mut buffer, &mut slot),
                volume::SINCE,
                no_failure,
                staging.map(|client| client as &mut dyn Beside),
            )
            .ok()?;
            (answer.key.0, answer.header.0, answer.epoch, answer.adopt)
        }
        _ => return None,
    };
    Some(Answer {
        key: key.try_into().ok()?,
        header: Vec::from(header),
        epoch,
        adopt,
    })
}

/// What `users` answers `new` or `open` with: the volume key, the header to
/// store (empty to keep the stored one), the boot counter's value and
/// whether the volume adopts it.
struct Answer {
    key: [u8; KEY],
    header: Vec<u8>,
    epoch: u64,
    adopt: bool,
}

/// Asks users to move the boot counter on, and answers its new value.
fn advance(users: u64) -> Option<u64> {
    let request = volume::Request::Advance(volume::AdvanceRequest::default());
    let mut buffer = [0; MAX_MESSAGE];
    let mut slot = 0;
    let answer: volume::AdvanceResponse = protocol::ask(
        users,
        |bytes: &mut [u8], handles: &mut [u64]| {
            request.encode(protocol::CALL, volume::SINCE, bytes, handles)
        },
        (&mut buffer, &mut slot),
        volume::SINCE,
        no_failure,
    )
    .ok()?;
    Some(answer.epoch)
}

/// Refuses a volume whose epoch is behind the boot counter, which a copy put
/// back from an earlier boot would be, then records the next epoch and moves
/// the counter to it. A volume that recorded it but lost power before the
/// counter moved is one ahead, and is accepted. A counter of 0 means there is
/// no TPM, and nothing to check.
fn check_epoch(users: u64, fs: &mut Fs<Volume>, counter: u64) -> Option<()> {
    if counter == 0 {
        return Some(());
    }
    let Some(next) = record_epoch(fs, counter) else {
        release_users(users, counter);
        return None;
    };
    (advance(users)? == next).then_some(())
}

/// The next epoch, once the volume records it, or `None` when the volume is
/// out of step with the boot counter or cannot record it.
fn record_epoch(fs: &mut Fs<Volume>, counter: u64) -> Option<u64> {
    let next = counter.checked_add(1)?;
    let recorded = fs.epoch()?;
    if recorded != counter && recorded != next {
        let _ = write(
            CONSOLE,
            b"files refused a volume out of step with the boot counter",
        );
        return None;
    }
    if recorded == counter {
        fs.set_epoch(next).ok()?;
    }
    Some(next)
}

/// Ends the wait of `users` for `advance` after an opened volume is refused
/// before the boot counter moves: `users` refuses any other request there
/// and leaves the disk closed, so the shell does not wait for it forever.
fn release_users(users: u64, counter: u64) {
    if counter != 0 {
        let _ = tell_none(users);
    }
}

fn no_failure(_: u32) -> Option<()> {
    None
}

/// Tells `users` that no volume is encrypted; false when it refuses.
fn tell_none(users: u64) -> bool {
    let request = volume::Request::None(volume::NoneRequest::default());
    let mut buffer = [0; MAX_MESSAGE];
    let mut slot = 0;
    let answer: Result<volume::NoneResponse, _> = protocol::ask(
        users,
        |bytes: &mut [u8], handles: &mut [u64]| {
            request.encode(protocol::CALL, volume::SINCE, bytes, handles)
        },
        (&mut buffer, &mut slot),
        volume::SINCE,
        no_failure,
    );
    answer.is_ok()
}

/// Reads the first [`area::SECTORS`] sectors of `disk`, which tell what it
/// holds.
fn read_start(disk: &mut Disk) -> Option<[[u8; BLOCK]; area::SECTORS]> {
    let mut start = [[0; BLOCK]; area::SECTORS];
    disk.read_blocks(0, &mut start).then_some(start)
}

/// Writes the header area of a new disk, the second copy first, so a power
/// loss leaves either the scratch magic, which formats the disk again, or a
/// whole copy.
fn write_area(disk: &mut Disk, header: &[u8]) -> Option<()> {
    let area = area::new(header)?;
    let sectors = area.as_chunks::<BLOCK>().0;
    (0..area::SECTORS)
        .rev()
        .all(|at| {
            sectors
                .get(at)
                .is_some_and(|sector| disk.write(at as u64, sector))
        })
        .then_some(())
}

/// Formats or mounts an encrypted disk of `kind`, serving `users` its
/// `staging` partition while it is asked.
fn open(
    users: u64,
    disk: Disk,
    (kind, sectors): (&Kind<'_>, u64),
    staging: Option<&mut StagingClient>,
) -> Option<Fs<Volume>> {
    match kind {
        Kind::Scratch => format_encrypted(users, disk, sectors, staging),
        Kind::Current(newest) => {
            mount_encrypted(users, disk, (newest.header, Some(newest)), staging)
        }
        Kind::Previous(header) => {
            mount_encrypted(users, disk, (header.unwrap_or_default(), None), staging)
        }
        Kind::First | Kind::Plain => None,
    }
}

/// Asks `users` for the key that opens `header`, then mounts the volume if
/// it is sealed and in step with the boot counter. When `users` sealed a new
/// machine secret, the header it answers replaces `stored` once the volume
/// has recorded the epoch, so a cut in between leaves the old header, which
/// is sealed again on the next boot. A new boot counter is adopted as the
/// volume's epoch. A disk in the previous format, without `stored`, cannot
/// take a new header and is never sealed again.
fn mount_encrypted(
    users: u64,
    disk: Disk,
    (header, stored): (&[u8], Option<&area::Newest<'_>>),
    staging: Option<&mut StagingClient>,
) -> Option<Fs<Volume>> {
    let first = stored.map_or(area::COPY_SECTORS, |_| area::SECTORS) as u64;
    let request = volume::OpenRequest::default()
        .with_header(Bytes(header))
        .with_replaceable(stored.is_some());
    let answer = ask(users, &volume::Request::Open(request), staging)?;
    let volume = Volume {
        disk,
        cipher: Some(Xts::new(&answer.key)),
        first,
    };
    let mounted = Fs::mount_sealed(volume, seal_key(&answer.key));
    if matches!(mounted, Err(Error::Denied)) {
        let _ = write(
            CONSOLE,
            b"files refused an encrypted volume that is not sealed",
        );
    }
    let Ok(mut fs) = mounted else {
        release_users(users, answer.epoch);
        return None;
    };
    let adopted = !answer.adopt || fs.set_epoch(answer.epoch).is_ok();
    let stored_new = answer.header.is_empty() || replace_header(&mut fs, stored, &answer.header);
    if !adopted || !stored_new {
        release_users(users, answer.epoch);
        return None;
    }
    check_epoch(users, &mut fs, answer.epoch)?;
    Some(fs)
}

/// Writes `header` over the older copy of the header area, before the
/// volume, and flushes it; tells the console either way.
fn replace_header(fs: &mut Fs<Volume>, stored: Option<&area::Newest<'_>>, header: &[u8]) -> bool {
    let disk = &mut fs.device_mut().disk;
    let replaced = stored
        .and_then(|stored| area::replace(stored, header))
        .is_some_and(|(at, copy)| {
            let sectors = copy.as_chunks::<BLOCK>().0;
            (at..)
                .zip(sectors)
                .all(|(at, sector)| disk.write(at as u64, sector))
                && disk.flush()
        });
    let line: &[u8] = if replaced {
        b"files replaced the volume header"
    } else {
        b"files cannot replace the volume header"
    };
    let _ = write(CONSOLE, line);
    replaced
}

/// Asks `users` for a new key and header, writes the header area and
/// formats a sealed volume after it.
fn format_encrypted(
    users: u64,
    mut disk: Disk,
    sectors: u64,
    staging: Option<&mut StagingClient>,
) -> Option<Fs<Volume>> {
    let request = volume::Request::New(volume::NewRequest::default());
    let Answer {
        key, header, epoch, ..
    } = ask(users, &request, staging)?;
    write_area(&mut disk, &header)?;
    let first = area::SECTORS as u64;
    let volume = Volume {
        disk,
        cipher: Some(Xts::new(&key)),
        first,
    };
    let mut directory_key = [0; 16];
    adkos_user::entropy(&mut directory_key).ok()?;
    let blocks = sectors.saturating_sub(first).min(MAX_BLOCKS);
    let mut fs = Fs::format_sealed(volume, blocks, directory_key, seal_key(&key)).ok()?;
    fs.set_epoch(epoch).ok()?;
    Some(fs)
}

/// The key that authenticates the blocks of an encrypted volume, kept apart
/// from the key that encrypts them.
fn seal_key(key: &[u8; KEY]) -> [u8; SEAL_KEY] {
    let derived = adkos_crypto::derive(key, SEAL, b"");
    let mut seal = [0; SEAL_KEY];
    seal.copy_from_slice(&derived[..SEAL_KEY]);
    seal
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

/// Mounts the first disk with a file system, after confirming a trial base
/// slot, with `users`' client of that disk's staging partition on
/// `staging_channel`. Kept out of `main` so its frame is gone while `files`
/// serves.
fn mount_first(
    disks: u64,
    token: u64,
    (users, staging_channel): (u64, u64),
) -> Result<Option<Mounted>, ()> {
    let mut asked = false;
    let mut found = Vec::new();
    for index in 0..disks.min(MAX_DISKS) {
        let Ok(client) = block::Client::open(FIRST_DISK.saturating_add(index)) else {
            continue;
        };
        let Some(sectors) = client.sectors() else {
            continue;
        };
        let mut disk = Disk {
            client: Rc::new(client),
            start: 0,
            len: sectors,
        };
        let staging = prepare(&mut disk, token);
        found.push((index, disk, staging));
    }
    for (index, mut disk, staging) in found {
        let sectors = disk.len;
        let Some(start) = read_start(&mut disk) else {
            continue;
        };
        let kind = area::kind(start.as_flattened());
        if kind == Kind::First {
            let _ = write(
                CONSOLE,
                b"files refused an encrypted volume of an older format",
            );
            continue;
        }
        let encrypted = kind != Kind::Plain;
        if asked {
            continue;
        }
        let mounted = if encrypted {
            asked = true;
            let mut client = staging_client(staging_channel, staging);
            open(users, disk, (&kind, sectors), client.as_mut()).map(|fs| (fs, client))
        } else {
            Fs::mount(Volume {
                disk,
                cipher: None,
                first: 0,
            })
            .ok()
            .filter(|_| {
                asked = true;
                let accepted = tell_none(users);
                if !accepted {
                    let _ = write(
                        CONSOLE,
                        b"files refused a volume without encryption on an encrypted machine",
                    );
                }
                accepted
            })
            .map(|fs| (fs, staging_client(staging_channel, staging)))
        };
        if let Some((fs, staging)) = mounted {
            let mut line = Text::<128>::new();
            let answer = |yes: bool| if yes { "yes" } else { "no" };
            if write!(
                line,
                "files ok disk={index} recovered={} blocks={} formatted={} encrypted={}",
                answer(fs.recovered()),
                fs.blocks(),
                answer(kind == Kind::Scratch),
                answer(encrypted)
            )
            .is_err()
                || write(CONSOLE, line.as_bytes()).is_err()
            {
                return Err(());
            }
            return Ok(Some((fs, staging)));
        }
    }
    if !asked {
        let _ = tell_none(users);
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
type Mounted = (Fs<Volume>, Option<StagingClient>);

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
        let _ = close(channel);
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
/// either channel fails, and the block protocol on the staging partition
/// to `users` while that channel lasts.
fn serve(mut fs: Fs<Volume>, clients: [u64; 2], mut staging: Option<StagingClient>) -> u64 {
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
                let _ = close(client.channel);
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
        let Ok((header, body, moved)) = protocol::wait_message(client, &mut request) else {
            return 0;
        };
        let owner = client == clients[1];
        let sent = reply_to(
            &mut fs,
            (client, owner, session),
            (&header, body, moved),
            (&mut data, &mut listed),
        );
        if let Some(moved) = moved {
            let _ = close(moved);
        }
        if sent.is_err() {
            return 0;
        }
    }
}

/// Answers one message from `client`, which is the users service when
/// `owner`; an error means the channel failed.
fn reply_to(
    fs: &mut Fs<Volume>,
    (client, owner, session): (u64, bool, &mut protocol::Session),
    (header, body, moved): (&wire::Header, &[u8], Option<u64>),
    (data, listed): (&mut [u8; file::MAX_DATA], &mut Vec<serve::Listed>),
) -> Result<(), ()> {
    if header.kind != wire::Kind::Request {
        return Ok(());
    }
    let levels = (file::SINCE, file::SINCE);
    let Some(level) = protocol::accept(client, session, header, body, levels).map_err(drop)? else {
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
    sent.map(drop).map_err(drop)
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
