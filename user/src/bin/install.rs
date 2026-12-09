//! Started by the `install` boot option in place of `files`, with its
//! grants: the console, the shell's channel and the disks
//! ([installer](../../../docs/installer.md)). Its argument is the number of
//! disks and the token of the base slot the loader booted, as for `files`,
//! 0 when it booted the ESP files. It finds its own disk, the one holding
//! that slot, and answers the shell's `install` protocol: `disks` lists
//! every disk attached.
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;
use core::fmt::Write;

use adkos_gpt::{BLOCK, TABLE_BUFFER, Table};
use adkos_proto::install::{self, DisksResponse, Request};
use adkos_serve::block::bus_name;
use adkos_user::block::{self, Identity};
use adkos_user::{MAX_MESSAGE, Text, protocol};
use adkos_wire::{self as wire, List, status};

adkos_user::entry!(main);

const SHELL: u64 = 1;
const FIRST_DISK: u64 = 2;
const MAX_DISKS: u64 = 4;

/// A disk attached, as `disks` lists it.
struct Found {
    name: Text<{ install::MAX_NAME }>,
    sectors: u64,
    identity: Identity,
    own: bool,
}

fn main(argument: u64) -> u64 {
    let disks = find(argument & 0xff, argument >> 8);
    serve(&disks)
}

/// The disks among the first `count` that answer, each named by its bus and
/// order on it, and whether it holds the base slot whose token is `token`.
fn find(count: u64, token: u64) -> Vec<Found> {
    let mut found: Vec<Found> = Vec::new();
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
        let own = holds_slot(&client, sectors, token);
        found.push(Found {
            name,
            sectors,
            identity,
            own,
        });
    }
    found
}

/// Answers the shell until its channel closes.
fn serve(disks: &[Found]) -> u64 {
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
    for (index, disk) in disks.iter().enumerate() {
        let others = disks
            .iter()
            .enumerate()
            .filter(|&(other, _)| other != index)
            .map(|(_, other)| &other.identity);
        let text = |bytes| core::str::from_utf8(bytes).unwrap_or_default();
        let entry = install::Disk::default()
            .with_name(wire::Text(text(disk.name.as_bytes())))
            .with_sectors(disk.sectors)
            .with_model(wire::Text(text(disk.identity.model())))
            .with_serial(wire::Text(text(disk.identity.telling_end(others))))
            .with_own(disk.own);
        if listed.push(entry).is_err() {
            break;
        }
    }
    let response = DisksResponse::default().with_disks(listed);
    protocol::answer(SHELL, header, Ok(&response), level)
}

/// Whether the GPT of the disk behind `client` lists the base slot whose
/// token is `token`, which makes it the install image's own disk. No slot
/// has the token 0.
fn holds_slot(client: &block::Client, sectors: u64, token: u64) -> bool {
    let mut buffer = alloc::vec![0; TABLE_BUFFER];
    let mut disk = Whole { client, sectors };
    Table::load(&mut disk, &mut buffer)
        .is_some_and(|table| table.slots().any(|(_, slot)| slot.token() == token))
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
