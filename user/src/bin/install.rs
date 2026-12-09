//! Started by the `install` boot option in place of `files`, with its
//! grants: the console, the shell's channel and the disks
//! ([installer](../../../docs/installer.md)). Its argument is the number of
//! disks and the token of the base slot the loader booted, as for `files`,
//! 0 when it booted the ESP files. It finds its own disk, the one holding
//! that slot, and answers the shell's `install` protocol: `disks` lists
//! every disk attached and `install` checks the confirmation and answers
//! where the partitions go.
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;
use core::fmt::Write;

use adkos_gpt::{BLOCK, ESP, Partition, TABLE_BUFFER, Table};
use adkos_proto::install::{
    self, DisksResponse, Failure, InstallRequest, InstallResponse, Request,
};
use adkos_serve::block::bus_name;
use adkos_user::install::{Found, KINDS, confirms, layout};
use adkos_user::{MAX_MESSAGE, Text, block, protocol};
use adkos_wire::{self as wire, List, status};

adkos_user::entry!(main);

const SHELL: u64 = 1;
const FIRST_DISK: u64 = 2;
const MAX_DISKS: u64 = 4;

/// The sizes in sectors of the install image's ESP and of the base slot it
/// booted, which every installed disk copies.
#[derive(Clone, Copy)]
struct Image {
    esp: u64,
    slot: u64,
}

fn main(argument: u64) -> u64 {
    let (disks, image) = find(argument & 0xff, argument >> 8);
    serve(&disks, image)
}

/// The disks among the first `count` that answer, each named by its bus and
/// order on it, and the install image found on the one that holds the base
/// slot whose token is `token`.
fn find(count: u64, token: u64) -> (Vec<Found>, Option<Image>) {
    let mut found: Vec<Found> = Vec::new();
    let mut image = None;
    for index in 0..count.min(MAX_DISKS) {
        let Ok(client) = block::Client::open(FIRST_DISK.saturating_add(index)) else {
            continue;
        };
        let (Some(sectors), Some(identity)) = (client.sectors(), client.identity()) else {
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
        let own = image_on(&client, sectors, token);
        image = image.or(own);
        found.push(Found {
            name,
            sectors,
            identity,
            own: own.is_some(),
        });
    }
    (found, image)
}

/// Answers the shell until its channel closes.
fn serve(disks: &[Found], image: Option<Image>) -> u64 {
    let mut buffer = [0; MAX_MESSAGE];
    let mut session = protocol::Session::default();
    let levels = (install::SINCE, install::SINCE);
    loop {
        let Ok((header, body, _)) = protocol::wait_message(SHELL, &mut buffer) else {
            return 0;
        };
        if header.kind != wire::Kind::Request || header.transaction == 0 {
            continue;
        }
        let level = match protocol::accept(SHELL, &mut session, &header, body, levels) {
            Ok(Some(level)) => level,
            Ok(None) => continue,
            Err(_) => return 1,
        };
        let sent = match Request::decode(&header, body, &[], level) {
            Ok(Request::Disks(_)) => answer_disks(&header, disks, level),
            Ok(Request::Install(request)) => {
                let answer = plan(&request, disks, image);
                answer_install(&header, answer.as_ref(), level)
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

/// Where the partitions go on the disk `request` names, once it is
/// confirmed unless `dry`; even `dry` refuses a disk the person cannot
/// confirm. Writing them comes in the next step of the
/// installer, so a confirmed install answers `failed` for now.
fn plan(
    request: &InstallRequest<'_>,
    disks: &[Found],
    image: Option<Image>,
) -> Result<[(u64, u64); KINDS.len()], Failure> {
    let disk = disks
        .iter()
        .find(|disk| disk.name.as_bytes() == request.name.0.as_bytes())
        .ok_or(Failure::NotFound)?;
    if disk.own {
        return Err(Failure::Own);
    }
    let image = image.ok_or(Failure::Failed)?;
    let layout = layout(disk.sectors, image.esp, image.slot).ok_or(Failure::TooSmall)?;
    let expected = disk.confirmation(disks).ok_or(Failure::Alike)?;
    if request.dry {
        return Ok(layout);
    }
    if !confirms(expected, request.confirmation.0) {
        return Err(Failure::Unconfirmed);
    }
    Err(Failure::Failed)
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

/// The install image on the disk behind `client`, if its GPT lists the base
/// slot whose token is `token` and a sole ESP, which makes it the install
/// image's own disk. No slot has the token 0.
fn image_on(client: &block::Client, sectors: u64, token: u64) -> Option<Image> {
    let mut buffer = alloc::vec![0; TABLE_BUFFER];
    let mut disk = Whole { client, sectors };
    let table = Table::load(&mut disk, &mut buffer)?;
    let (_, slot) = table.slots().find(|(_, slot)| slot.token() == token)?;
    let esp = table.sole(ESP)?;
    Some(Image {
        esp: size(&esp)?,
        slot: size(&slot)?,
    })
}

/// How many sectors `partition` takes.
fn size(partition: &Partition) -> Option<u64> {
    partition.last.checked_sub(partition.first)?.checked_add(1)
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

    fn last_block(&self) -> u64 {
        self.sectors.saturating_sub(1)
    }
}
