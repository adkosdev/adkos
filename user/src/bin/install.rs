//! Started by the `install` boot option in place of `files`, with its
//! grants: the console, the shell's channel and the disks
//! ([installer](../../../docs/installer.md)). Its argument is the number of
//! disks and the token of the base slot the loader booted, as for `files`,
//! 0 when it booted the ESP files. It finds its own disk, the one holding
//! that slot, and lists every disk on the console; installing on one comes
//! with the `install` protocol.
#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use core::fmt::Write;

use adkos_gpt::{BLOCK, TABLE_BUFFER, Table};
use adkos_user::{Text, block, write};

adkos_user::entry!(main);

const CONSOLE: u64 = 0;
const FIRST_DISK: u64 = 2;
const MAX_DISKS: u64 = 4;

fn main(argument: u64) -> u64 {
    let disks = argument & 0xff;
    let token = argument >> 8;
    for index in 0..disks.min(MAX_DISKS) {
        let Ok(client) = block::Client::open(FIRST_DISK.saturating_add(index)) else {
            continue;
        };
        let Some(sectors) = client.sectors() else {
            continue;
        };
        let own = holds_slot(&client, sectors, token);
        if show(index, sectors, own).is_err() {
            return 1;
        }
    }
    0
}

/// Writes `install disk=<index> sectors=<sectors> own=<yes|no>` on the
/// console.
fn show(index: u64, sectors: u64, own: bool) -> Result<(), ()> {
    let mut line = Text::<96>::new();
    let own = if own { "yes" } else { "no" };
    write!(line, "install disk={index} sectors={sectors} own={own}").map_err(drop)?;
    write(CONSOLE, line.as_bytes()).map(drop).map_err(drop)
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
