//! Started on an install image in place of `files`, with its
//! grants: the console, the shell's channel and the disks
//! ([installer](../../../docs/installer.md)). Its argument is the number of
//! disks and the token of the base slot the loader booted, as for `files`,
//! 0 when it booted the ESP files. It finds its own disk, the one holding
//! that slot, and answers the shell's `install` protocol: `disks` lists
//! every disk attached, `install` checks the confirmation, writes the
//! installed disk and answers where its partitions went, and `erase` erases
//! one.
//!
//! Attack: pending COB-3, logic moved to libraries with host tests, fuzz and
//! mutants
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;
use core::fmt::Write;

use adkos_gpt::installed::{self, Mode, PARTITIONS, unique};
use adkos_gpt::{BLOCK, ESP, Partition, TABLE_BUFFER, Table};
use adkos_protocols::install::{
    self, Contents, DisksResponse, EraseRequest, EraseResponse, Failure, InstallRequest,
    InstallResponse, Request,
};
use adkos_secure_boot::staging;
use adkos_serve::block::bus_name;
use adkos_user::block::{MAX_BYTES, MAX_SECTORS, SECTOR};
use adkos_user::install::{Found, KINDS, choose, confirms, layout, mode, parts, sole};
use adkos_user::protocol::{self, patience};
use adkos_user::{MAX_MESSAGE, Text, block, disk_parts, entropy};
use adkos_vault::header::disk;
use adkos_wire::{self as wire, List, status};

adkos_user::entry!(main);

const SHELL: u64 = 1;
const FIRST_DISK: u64 = 2;
const MAX_DISKS: u64 = 4;
/// The sectors of the staging partition's two header copies.
const STAGING_HEADERS: u64 = staging::PAYLOADS / SECTOR as u64;

/// Where the install image's ESP and the base slot it booted lie on its
/// own disk, the `disk`th found; every installed disk copies them.
#[derive(Clone, Copy)]
struct Image {
    disk: usize,
    esp: Extent,
    slot: Extent,
}

/// A partition's first sector and how many it takes.
#[derive(Clone, Copy)]
struct Extent {
    first: u64,
    sectors: u64,
}

/// The disks attached, with the client of each, and the install image.
struct Attached {
    disks: Vec<Found>,
    clients: Vec<block::Client>,
    image: Option<Image>,
}

/// A disk that answered: its client, its sectors, its identity, and what
/// [`image_on`] says of it.
type Looked = (block::Client, u64, block::Identity, (bool, Option<Image>));

fn main(argument: u64) -> u64 {
    serve(&find(argument & 0xff, argument >> 8))
}

/// The disks among the first `count` that answer, each named by its bus and
/// order on it, and the install image found on the one that holds the base
/// slot whose token is `token`: none when two disks hold it, since either
/// could be a copy someone changed.
fn find(count: u64, token: u64) -> Attached {
    let mut found: Vec<Found> = Vec::new();
    let mut clients = Vec::new();
    let mut images = Vec::new();
    for index in 0..count.min(MAX_DISKS) {
        let look = || look_at(index, token, found.len());
        let Some((client, sectors, identity, (own, image))) =
            protocol::within(patience::LOOK, look)
        else {
            continue;
        };
        let order = found
            .iter()
            .filter(|disk| disk.identity.bus == identity.bus)
            .count();
        let mut name = Text::new();
        if write!(name, "{}{order}", bus_name(identity.bus)).is_err() {
            continue;
        }
        images.push(image);
        found.push(Found {
            name,
            sectors,
            identity,
            own,
        });
        clients.push(client);
    }
    Attached {
        disks: found,
        clients,
        image: sole(images),
    }
}

/// The disk at `index`, when it answers, and the install image on it as that
/// of the disk at `place` among those found.
fn look_at(index: u64, token: u64, place: usize) -> Option<Looked> {
    let client = block::Client::open(FIRST_DISK.saturating_add(index)).ok()?;
    let (sectors, identity) = (client.sectors()?, client.identity()?);
    let own = image_on(&client, sectors, token, place);
    Some((client, sectors, identity, own))
}

/// Answers the shell until its channel closes.
fn serve(attached: &Attached) -> u64 {
    protocol::limit(SHELL, install::MESSAGE_HANDLES);
    let mut buffer = [0; MAX_MESSAGE];
    let mut session = protocol::Session::default();
    let levels = install::speaks::<{ install::SINCE }>();
    loop {
        let Ok((header, body, moved)) = protocol::wait_message(SHELL, &mut buffer) else {
            return 0;
        };
        if let Some(moved) = moved {
            adkos_user::release(moved);
        }
        if header.kind != wire::Kind::Request || header.transaction == 0 {
            continue;
        }
        let level = match protocol::accept(SHELL, &mut session, &header, body, levels) {
            Ok(Some(level)) => level,
            Ok(None) => continue,
            Err(_) => return 1,
        };
        let sent = match Request::decode(&header, body, &[], level) {
            Ok(Request::Disks(_)) => answer_disks(&header, &attached.disks, level),
            Ok(Request::Install(request)) => {
                let work = || install(&request, attached);
                let answer = protocol::within(patience::COPY, work);
                answer_install(&header, answer.as_ref(), level)
            }
            Ok(Request::Erase(request)) => {
                let answer = protocol::within(patience::COPY, || erase(&request, attached));
                let answer = answer.map(|held| EraseResponse::default().with_held(held));
                let answer = answer.as_ref().map_err(|failure| failure.value());
                protocol::answer(SHELL, &header, answer, level)
            }
            Ok(_) | Err(wire::Error::Method) => {
                protocol::answer::<u32>(SHELL, &header, Err(status::UNKNOWN_METHOD), level)
            }
            Err(_) => protocol::answer::<u32>(SHELL, &header, Err(status::BAD_MESSAGE), level),
        };
        if sent.is_err() {
            return 2;
        }
    }
}

/// Lists `disks`, each serial number cut to the end that tells it from
/// the others.
fn answer_disks(
    header: &wire::Header,
    disks: &[Found],
    level: u32,
) -> Result<u64, adkos_user::Error> {
    let mut listed = List::default();
    for disk in disks {
        let entry = install::Disk::default()
            .with_name(wire::Text(text(disk.name.as_bytes())))
            .with_sectors(disk.sectors)
            .with_model(wire::Text(text(disk.identity.model())))
            .with_serial(wire::Text(text(disk.telling_end(disks))))
            .with_own(disk.own);
        if listed.push(entry).is_err() {
            break;
        }
    }
    let response = DisksResponse::default().with_disks(listed);
    protocol::answer(SHELL, header, Ok(&response), level)
}

/// Installs on the disk `request` names once it is confirmed, and answers
/// where the partitions went; with `dry`, only where they would go. Even
/// `dry` refuses a disk the person cannot confirm.
fn install(
    request: &InstallRequest<'_>,
    attached: &Attached,
) -> Result<[(u64, u64); KINDS.len()], Failure> {
    let (index, expected) = choose(&attached.disks, request.name.0)?;
    let disk = attached.disks.get(index).ok_or(Failure::NotFound)?;
    let image = attached.image.ok_or(Failure::NoImage)?;
    let mode = mode(request.mode).ok_or(Failure::Failed)?;
    let (esp, slot) = (image.esp.sectors, image.slot.sectors);
    let blank = parts(disk.sectors, esp, slot, [[0; 16]; PARTITIONS], mode);
    let planned = blank
        .and_then(|blank| layout(&blank, &mut [0; installed::TABLE]))
        .ok_or(Failure::TooSmall)?;
    if request.dry {
        return Ok(planned);
    }
    if !confirms(expected, request.confirmation.0) {
        return Err(Failure::Unconfirmed);
    }
    let (Some(from), Some(to)) = (
        attached.clients.get(image.disk),
        attached.clients.get(index),
    ) else {
        return Err(Failure::Failed);
    };
    write(from, to, disk.sectors, image, mode).ok_or(Failure::Failed)
}

/// Erases the disk `request` names once it is confirmed, and answers what it
/// held; with `dry`, only that.
fn erase(request: &EraseRequest<'_>, attached: &Attached) -> Result<Contents, Failure> {
    let (index, expected) = choose(&attached.disks, request.name.0)?;
    let (Some(disk), Some(client)) = (attached.disks.get(index), attached.clients.get(index))
    else {
        return Err(Failure::Failed);
    };
    if !request.dry && !confirms(expected, request.confirmation.0) {
        return Err(Failure::Unconfirmed);
    }
    if disk.sectors < 2 * installed::ENDS {
        return Err(Failure::TooSmall);
    }
    if request.dry {
        return Ok(disk_parts::contents(client, disk.sectors));
    }
    let mut guid = [0; 16];
    entropy(&mut guid).map_err(|_| Failure::Failed)?;
    disk_parts::erase(client, disk.sectors, unique(guid)).ok_or(Failure::Failed)
}

/// Writes an installed disk on `to`, of `sectors`, from the install image
/// on `from`, and answers where its partitions went. It first erases the
/// volumes on it, and then its table, and writes the new table last, so a disk
/// cut off midway holds no partition: it is installed again. The data partition
/// names `mode`.
fn write(
    from: &block::Client,
    to: &block::Client,
    sectors: u64,
    image: Image,
    mode: Mode,
) -> Option<[(u64, u64); PARTITIONS]> {
    let mut random = [[0; 16]; PARTITIONS + 1];
    entropy(random.as_flattened_mut()).ok()?;
    let [guid, uniques @ ..] = random.map(unique);
    let (esp_sectors, slot_sectors) = (image.esp.sectors, image.slot.sectors);
    let installed = parts(sectors, esp_sectors, slot_sectors, uniques, mode)?;
    let mut entries = [0; installed::TABLE];
    let written = layout(&installed, &mut entries)?;
    let [esp, slot_a, slot_b, staging, data] = written;
    disk_parts::erase(to, sectors, guid)?;
    let copied = copy(from, image.esp, to, esp.0)
        && copy(from, image.slot, to, slot_a.0)
        && clear(to, slot_b.0, 1)
        && clear(to, staging.0, STAGING_HEADERS)
        && disk::mark_scratch(&mut Data {
            client: to,
            first: data.0,
        });
    if !copied {
        return None;
    }
    installed::seal(
        &mut Whole {
            client: to,
            sectors,
        },
        &entries,
        guid,
    )?;
    to.flush().then_some(written)
}

/// The data partition of the disk behind `client`, from its sector `first`.
struct Data<'a> {
    client: &'a block::Client,
    first: u64,
}

impl Data<'_> {
    fn transfer(&self, write: bool, offset: u64, data: &mut [u8]) -> bool {
        self.first
            .checked_add(offset / SECTOR_BYTES)
            .is_some_and(|at| self.client.transfer(write, at, data))
    }
}

/// Marking the disk moves one [`disk::UNIT`] at a time, which one transfer
/// holds.
impl disk::Disk for Data<'_> {
    fn read(&mut self, offset: u64, data: &mut [u8]) -> bool {
        self.transfer(false, offset, data)
    }

    fn write(&mut self, offset: u64, data: &[u8]) -> bool {
        self.transfer(true, offset, &mut Vec::from(data))
    }

    fn flush(&mut self) -> bool {
        self.client.flush()
    }
}

const SECTOR_BYTES: u64 = SECTOR as u64;
const _: () = assert!(disk::UNIT <= MAX_BYTES);

/// Copies `extent` of `from` to `at` on `to`.
fn copy(from: &block::Client, extent: Extent, to: &block::Client, at: u64) -> bool {
    let mut chunk = [0; MAX_BYTES];
    pieces(extent.sectors).all(|(done, bytes)| {
        let (Some(piece), Some(source), Some(target)) = (
            chunk.get_mut(..bytes),
            extent.first.checked_add(done),
            at.checked_add(done),
        ) else {
            return false;
        };
        from.transfer(false, source, piece) && to.transfer(true, target, piece)
    })
}

/// Writes zeros over `sectors` from `first` on `to`.
fn clear(to: &block::Client, first: u64, sectors: u64) -> bool {
    let mut zeros = [0; MAX_BYTES];
    pieces(sectors).all(|(done, bytes)| {
        let (Some(piece), Some(target)) = (zeros.get_mut(..bytes), first.checked_add(done)) else {
            return false;
        };
        to.transfer(true, target, piece)
    })
}

/// The pieces of `sectors`, each at most one transfer: the sectors before
/// it and its bytes.
fn pieces(sectors: u64) -> impl Iterator<Item = (u64, usize)> {
    let most = MAX_SECTORS as u64;
    (0..sectors).step_by(MAX_SECTORS).map(move |done| {
        let count = sectors.saturating_sub(done).min(most);
        (
            done,
            usize::try_from(count).unwrap_or(0).saturating_mul(SECTOR),
        )
    })
}

fn answer_install(
    header: &wire::Header,
    answer: Result<&[(u64, u64); KINDS.len()], &Failure>,
    level: u32,
) -> Result<u64, adkos_user::Error> {
    let layout = match answer {
        Ok(layout) => layout,
        Err(failure) => {
            return protocol::answer::<u32>(SHELL, header, Err(failure.value()), level);
        }
    };
    let mut partitions = List::default();
    for (kind, &(first, sectors)) in KINDS.iter().zip(layout) {
        let partition = install::Partition::default()
            .with_kind(wire::Text(kind))
            .with_first(first)
            .with_sectors(sectors);
        if partitions.push(partition).is_err() {
            break;
        }
    }
    let response = InstallResponse::default().with_partitions(partitions);
    protocol::answer(SHELL, header, Ok(&response), level)
}

fn text(bytes: &[u8]) -> &str {
    core::str::from_utf8(bytes).unwrap_or_default()
}

/// Whether the disk behind `client`, the `disk`th found, is the install image's
/// own, whose GPT lists the base slot with the token `token`, and the image on
/// it, if it also has a sole ESP. No slot has the token 0.
fn image_on(
    client: &block::Client,
    sectors: u64,
    token: u64,
    disk: usize,
) -> (bool, Option<Image>) {
    let mut buffer = alloc::vec![0; TABLE_BUFFER];
    let mut whole = Whole { client, sectors };
    let Some(table) = Table::load(&mut whole, &mut buffer) else {
        return (false, None);
    };
    let Some((_, slot)) = table.slots().find(|(_, slot)| slot.token() == token) else {
        return (false, None);
    };
    let image = || {
        Some(Image {
            disk,
            esp: extent(&table.sole(ESP)?)?,
            slot: extent(&slot)?,
        })
    };
    (true, image())
}

fn extent(partition: &Partition) -> Option<Extent> {
    let sectors = partition
        .last
        .checked_sub(partition.first)?
        .checked_add(1)?;
    Some(Extent {
        first: partition.first,
        sectors,
    })
}

/// A whole disk, read and written one sector at a time.
struct Whole<'a> {
    client: &'a block::Client,
    sectors: u64,
}

impl adkos_gpt::Disk for Whole<'_> {
    fn read(&mut self, block: u64, data: &mut [u8]) -> bool {
        data.chunks_mut(BLOCK).zip(block..).all(|(chunk, at)| {
            let mut sector = [0; BLOCK];
            let read = self.client.transfer(false, at, &mut sector);
            for (to, from) in chunk.iter_mut().zip(sector) {
                *to = from;
            }
            read
        })
    }

    fn write(&mut self, block: u64, data: &[u8]) -> bool {
        data.chunks(BLOCK).zip(block..).all(|(chunk, at)| {
            let mut sector = [0; BLOCK];
            for (to, from) in sector.iter_mut().zip(chunk) {
                *to = *from;
            }
            self.client.transfer(true, at, &mut sector)
        })
    }

    fn flush(&mut self) -> bool {
        self.client.flush()
    }

    fn last_block(&self) -> u64 {
        self.sectors.saturating_sub(1)
    }
}
