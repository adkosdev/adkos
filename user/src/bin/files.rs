#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;
use core::fmt::Write;

use adkos_crypto::Xts;
use adkos_fs::{BLOCK, Device, Error, Fs, MAX_BLOCKS, SEAL_KEY};
use adkos_proto::file::{self, Request};
use adkos_serve::file::{self as serve, Reply};
use adkos_user::{
    FOREVER, MAX_MESSAGE, Text, block, close, fill, protocol, volume, wait_any, write,
};
use adkos_vault::area;
use adkos_wire::{self as wire, Bytes, status};

adkos_user::entry!(main);

const CONSOLE: u64 = 0;
const SHELL: u64 = 1;
const FIRST_DISK: u64 = 2;
const MAX_DISKS: u64 = 4;
const SCRATCH: &[u8] = b"adkos-scratch";
/// The previous encrypted disk format: the magic, the header's length and the
/// header that `users` builds, in one copy over the first eight sectors; the
/// file system follows. It is still opened, never written.
const CRYPT2: &[u8] = b"adkos-crypt2\0";
const CRYPT2_SECTORS: usize = 8;
const _: () = assert!(CRYPT2.len() + 2 + volume::MAX_HEADER <= CRYPT2_SECTORS * BLOCK);
const OLD_CRYPT: &[u8] = b"adkos-crypt\0";
const ADKFS: &[u8] = b"adkfs\0";
const _: () = assert!(area::SECTOR == BLOCK);
const KEY: usize = 64;
const SEAL: &[u8] = b"adkos volume seal";

struct Disk(block::Client);

impl Device for Disk {
    fn read(&mut self, block: u64, data: &mut [u8; BLOCK]) -> bool {
        self.0.transfer(false, block, data)
    }

    fn write(&mut self, block: u64, data: &[u8; BLOCK]) -> bool {
        let mut copy = *data;
        self.0.transfer(true, block, &mut copy)
    }

    fn read_blocks(&mut self, block: u64, data: &mut [[u8; BLOCK]]) -> bool {
        data.chunks_mut(block::MAX_SECTORS)
            .zip((block..).step_by(block::MAX_SECTORS))
            .all(|(chunk, first)| self.0.transfer(false, first, chunk.as_flattened_mut()))
    }

    fn flush(&mut self) -> bool {
        self.0.flush()
    }
}

struct Whole<'a>(&'a mut Disk, u64);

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
        self.1.saturating_sub(1)
    }
}

fn confirm(disk: &mut Disk, sectors: u64, token: u64) -> Result<(), ()> {
    if token == 0 {
        return Ok(());
    }
    let mut whole = Whole(disk, sectors);
    let mut buffer = alloc::vec![0; adkos_gpt::TABLE_BUFFER];
    let Some(mut table) = adkos_gpt::Table::load(&mut whole, &mut buffer) else {
        return Ok(());
    };
    let trying = table.slots().find_map(|(index, partition)| {
        let slot = adkos_gpt::Slot::from_attributes(partition.attributes);
        (slot.trying && partition.token() == token)
            .then(|| (index, slot.confirmed().attributes(partition.attributes)))
    });
    let Some((index, attributes)) = trying else {
        return Ok(());
    };
    let mut line = Text::<64>::new();
    if !table.set(&mut whole, index, attributes)
        || !whole.0.flush()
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
/// store in it, with the value of the boot counter.
fn ask(users: u64, request: &volume::Request<'_>) -> Option<([u8; KEY], Vec<u8>, u64)> {
    let mut buffer = [0; MAX_MESSAGE];
    let mut slot = 0;
    let encode = |bytes: &mut [u8], handles: &mut [u64]| {
        request.encode(protocol::CALL, volume::SINCE, bytes, handles)
    };
    let (key, header, epoch) = match request {
        volume::Request::New(_) => {
            let answer: volume::NewResponse<'_> = protocol::ask(
                users,
                encode,
                (&mut buffer, &mut slot),
                volume::SINCE,
                no_failure,
            )
            .ok()?;
            (answer.key.0, answer.header.0, answer.epoch)
        }
        volume::Request::Open(_) => {
            let answer: volume::OpenResponse<'_> = protocol::ask(
                users,
                encode,
                (&mut buffer, &mut slot),
                volume::SINCE,
                no_failure,
            )
            .ok()?;
            (answer.key.0, &[][..], answer.epoch)
        }
        _ => return None,
    };
    Some((key.try_into().ok()?, Vec::from(header), epoch))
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

/// What a disk holds, from how it starts.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// The scratch magic: formatted encrypted, in the current format.
    Fresh,
    /// An encrypted volume in the current format, `adkos-crypt3`.
    Encrypted,
    /// An encrypted volume in the previous format, `adkos-crypt2`.
    Previous,
    /// The first format, whose key came from the TPM alone: refused.
    Refused,
    /// Anything else: mounted unencrypted if it holds a file system.
    Plain,
}

/// What `disk` holds, from its first sector or, when a power loss cut the
/// first copy of the header area short, the second copy's first sector. A
/// plain file system's own first sector rules out the second, which may lie
/// in its journal and hold whatever a program wrote.
fn kind(disk: &mut Disk) -> Option<Kind> {
    let mut first = [0; BLOCK];
    if !disk.read(0, &mut first) {
        return None;
    }
    let kind = if first.starts_with(OLD_CRYPT) {
        Kind::Refused
    } else if first.starts_with(SCRATCH) {
        Kind::Fresh
    } else if first.starts_with(CRYPT2) {
        Kind::Previous
    } else if area::starts(&first) || (!first.starts_with(ADKFS) && second_copy_starts(disk)) {
        Kind::Encrypted
    } else {
        Kind::Plain
    };
    Some(kind)
}

fn second_copy_starts(disk: &mut Disk) -> bool {
    let mut sector = [0; BLOCK];
    disk.read(area::COPY_SECTORS as u64, &mut sector) && area::starts(&sector)
}

/// The header of a disk in the previous format, or `None` when it does not
/// fit.
fn previous_header(sectors: &[[u8; BLOCK]; CRYPT2_SECTORS]) -> Option<&[u8]> {
    let rest = sectors.as_flattened().strip_prefix(CRYPT2)?;
    let (&len, rest) = rest.split_first_chunk::<2>()?;
    let len = usize::from(u16::from_le_bytes(len));
    rest.get(..len).filter(|_| len <= volume::MAX_HEADER)
}

/// The header stored on an encrypted disk of `kind`, and the
/// sector where its file system starts; an empty header when none is
/// readable, which `users` refuses.
fn stored_header(disk: &mut Disk, kind: Kind) -> (Vec<u8>, u64) {
    if kind == Kind::Previous {
        let mut sectors = [[0; BLOCK]; CRYPT2_SECTORS];
        let read = disk.read_blocks(0, &mut sectors);
        let header = previous_header(&sectors).filter(|_| read);
        return (Vec::from(header.unwrap_or_default()), CRYPT2_SECTORS as u64);
    }
    let mut sectors = [[0; BLOCK]; area::SECTORS];
    let read = disk.read_blocks(0, &mut sectors);
    let header = sectors
        .as_flattened()
        .try_into()
        .ok()
        .and_then(area::newest)
        .filter(|_| read)
        .map(|newest| Vec::from(newest.header));
    (header.unwrap_or_default(), area::SECTORS as u64)
}

/// Writes both copies of the header area of a new disk.
fn write_area(disk: &mut Disk, header: &[u8]) -> Option<()> {
    let copy = area::encode(0, header)?;
    let sectors = copy.as_chunks::<BLOCK>().0;
    (0..area::SECTORS as u64)
        .zip(sectors.iter().cycle())
        .all(|(at, sector)| disk.write(at, sector))
        .then_some(())
}

fn open(users: u64, disk: Disk, kind: Kind, sectors: u64) -> Option<Fs<Volume>> {
    if kind == Kind::Fresh {
        format_encrypted(users, disk, sectors)
    } else {
        mount_encrypted(users, disk, kind)
    }
}

/// Asks `users` for the key of the stored header, then mounts the volume if
/// it is sealed and in step with the boot counter.
fn mount_encrypted(users: u64, mut disk: Disk, kind: Kind) -> Option<Fs<Volume>> {
    let (header, first) = stored_header(&mut disk, kind);
    let request = volume::OpenRequest::default().with_header(Bytes(&header));
    let (key, _, epoch) = ask(users, &volume::Request::Open(request))?;
    let volume = Volume {
        disk,
        cipher: Some(Xts::new(&key)),
        first,
    };
    let mounted = Fs::mount_sealed(volume, seal_key(&key));
    if matches!(mounted, Err(Error::Denied)) {
        let _ = write(
            CONSOLE,
            b"files refused an encrypted volume that is not sealed",
        );
    }
    let Ok(mut fs) = mounted else {
        release_users(users, epoch);
        return None;
    };
    check_epoch(users, &mut fs, epoch)?;
    Some(fs)
}

/// Asks `users` for a new key and header, writes the header area and
/// formats a sealed volume after it.
fn format_encrypted(users: u64, mut disk: Disk, sectors: u64) -> Option<Fs<Volume>> {
    let request = volume::Request::New(volume::NewRequest::default());
    let (key, header, epoch) = ask(users, &request)?;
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
    match mount_first(disks, token, users) {
        Ok(Some(fs)) => serve(fs, [SHELL, users]),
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
/// slot. Kept out of `main` so its frame is gone while `files` serves.
fn mount_first(disks: u64, token: u64, users: u64) -> Result<Option<Fs<Volume>>, ()> {
    let mut asked = false;
    let mut found = Vec::new();
    for index in 0..disks.min(MAX_DISKS) {
        let Ok(client) = block::Client::open(FIRST_DISK.saturating_add(index)) else {
            continue;
        };
        let mut disk = Disk(client);
        let Some(sectors) = disk.0.sectors() else {
            continue;
        };
        if confirm(&mut disk, sectors, token).is_err() {
            let _ = write(CONSOLE, b"files cannot confirm the base slot");
        }
        found.push((index, disk, sectors));
    }
    for (index, mut disk, sectors) in found {
        let Some(kind) = kind(&mut disk) else {
            continue;
        };
        if kind == Kind::Refused {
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
            open(users, disk, kind, sectors)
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
        };
        if let Some(fs) = mounted {
            let mut line = Text::<128>::new();
            let answer = |yes: bool| if yes { "yes" } else { "no" };
            if write!(
                line,
                "files ok disk={index} recovered={} blocks={} formatted={} encrypted={}",
                answer(fs.recovered()),
                fs.blocks(),
                answer(kind == Kind::Fresh),
                answer(encrypted)
            )
            .is_err()
                || write(CONSOLE, line.as_bytes()).is_err()
            {
                return Err(());
            }
            return Ok(Some(fs));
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

fn serve(mut fs: Fs<Volume>, clients: [u64; 2]) -> u64 {
    let mut request = [0; MAX_MESSAGE];
    let mut data = [0; file::MAX_DATA];
    let mut listed = Vec::new();
    let mut sessions = [protocol::Session::default(); 2];
    loop {
        let Some(ready) = wait_any(&clients, FOREVER)
            .ok()
            .filter(|&ready| ready < clients.len())
        else {
            return 0;
        };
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
