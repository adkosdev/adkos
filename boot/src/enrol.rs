//! Enrols the machine's own Secure Boot key from what `users` staged, when
//! the firmware is in setup mode ([installer](../../docs/installer.md#staging)).
//! The staging partition is not trusted: the firmware checks every
//! signature, and the loader only ever gains a certificate table.
//!
//! Attack: pending LF-11, mutants over the crate, every survivor killed

use alloc::vec::Vec;
use core::fmt::Write;

use adkos_gpt::{BLOCK, Disk, STAGING, TABLE_BUFFER, Table};
use adkos_secure_boot::staging::{self, Entry, Kind};
use adkos_secure_boot::{Variable, enrol};

use crate::Console;
use crate::arch::LOADER_PATH;
use crate::uefi::{Firmware, PAGE_SIZE};

const SECTOR: u64 = BLOCK as u64;

/// The variables to set, in order: setting `PK` ends setup mode.
const VARIABLES: [(Kind, Variable); 3] = [
    (Kind::Database, Variable::Database),
    (Kind::KeyExchangeKey, Variable::KeyExchangeKey),
    (Kind::PlatformKey, Variable::PlatformKey),
];

/// In setup mode, replaces the loader on the ESP with its signed copy and
/// sets `db`, `KEK` and `PK`, saying on the console how it went.
pub fn apply(firmware: &Firmware) {
    if firmware.secure_boot().setup_mode != 1 {
        return;
    }
    let _ = match enrol(firmware) {
        Ok(()) => writeln!(Console(firmware), "adkos-boot: secure boot key enrolled"),
        Err(reason) => writeln!(
            Console(firmware),
            "adkos-boot: secure boot key not enrolled ({reason})"
        ),
    };
}

fn enrol(firmware: &Firmware) -> Result<(), &'static str> {
    let staged = staged(firmware)?;
    let payload = |kind| {
        staged
            .iter()
            .find(|(entry, _)| entry.kind == kind)
            .map(|(_, payload)| *payload)
            .ok_or("incomplete")
    };
    agree(
        payload(Kind::Database)?,
        payload(Kind::KeyExchangeKey)?,
        payload(Kind::PlatformKey)?,
    )?;
    replace_loader(firmware, payload(Kind::SignedLoader)?)?;
    for (kind, variable) in VARIABLES {
        set(firmware, variable, payload(kind)?)?;
    }
    Ok(())
}

/// Checks that the staged writes enrol one key: `KEK` holds what `PK`
/// holds, and `db` starts with it, so the key that signed the loader is
/// the one the firmware will trust.
fn agree(database: &[u8], exchange: &[u8], platform: &[u8]) -> Result<(), &'static str> {
    let value = |write| enrol::written_value(write).ok_or("staging damaged");
    let key = value(platform)?;
    if value(exchange)? == key && value(database)?.starts_with(key) {
        Ok(())
    } else {
        Err("staged keys disagree")
    }
}

/// The entries of the newest staging header on the boot disk, each with
/// its payload in pages of its own (the loader's heap is small), once each
/// payload is the one its entry names.
fn staged(firmware: &Firmware) -> Result<Vec<(Entry, &'static [u8])>, &'static str> {
    let mut disk = firmware.boot_disk().ok_or("no boot disk")?;
    let buffer = firmware
        .allocate_pages(TABLE_BUFFER / PAGE_SIZE)
        .map_err(|_| "out of memory")?;
    let table = Table::load(&mut disk, buffer).ok_or("no partition table")?;
    let partition = table.sole(STAGING).ok_or("no staging partition")?;
    let sectors = partition
        .last
        .saturating_sub(partition.first)
        .saturating_add(1);
    let len = sectors.saturating_mul(SECTOR);
    if len < staging::PAYLOADS {
        return Err("staging partition too small");
    }
    let mut copies = [[0; staging::SECTOR]; 2];
    for (copy, offset) in copies.iter_mut().zip(staging::COPY_OFFSETS) {
        if !disk.read(
            partition
                .first
                .saturating_add(offset.saturating_div(SECTOR)),
            copy,
        ) {
            return Err("staging unreadable");
        }
    }
    let [first, second] = &copies;
    let header = staging::newest([first, second], len).ok_or("nothing staged")?;
    let mut staged = Vec::with_capacity(header.entries.len());
    for entry in header.entries {
        let len = entry.len as usize;
        let payload = firmware
            .allocate_pages(len.div_ceil(PAGE_SIZE).max(1))
            .map_err(|_| "out of memory")?;
        let block = partition
            .first
            .saturating_add(entry.offset.saturating_div(SECTOR));
        let sectors = payload
            .get_mut(..len.next_multiple_of(BLOCK))
            .ok_or("out of memory")?;
        if !disk.read(block, sectors) {
            return Err("staging unreadable");
        }
        let payload: &'static [u8] = payload.get(..len).ok_or("out of memory")?;
        if !entry.holds(payload) {
            return Err("staging damaged");
        }
        staged.push((entry, payload));
    }
    Ok(staged)
}

/// Makes the loader file the `signed` copy in place: its certificate table
/// first, then the entry that names it, so a power loss between the two
/// leaves a loader that boots in setup mode. Nothing is written when it is
/// signed already.
fn replace_loader(firmware: &Firmware, signed: &[u8]) -> Result<(), &'static str> {
    let own = firmware
        .read_file(LOADER_PATH)
        .map_err(|_| "loader unreadable")?;
    if own == signed {
        return Ok(());
    }
    let plan = enrol::in_place(own, signed).ok_or("staged loader is not this one")?;
    firmware
        .write_file(
            LOADER_PATH,
            &[
                (plan.tail_at, plan.tail),
                (plan.directory_at, plan.directory),
            ],
        )
        .map_err(|_| "loader unwritable")
}

/// Passes the authenticated `write` to `variable`, unless it already holds
/// that value from a boot cut short.
fn set(firmware: &Firmware, variable: Variable, write: &[u8]) -> Result<(), &'static str> {
    let (name, vendor) = variable.name_and_vendor();
    let value = enrol::written_value(write).ok_or("staging damaged")?;
    if variable != Variable::PlatformKey && firmware.variable_holds(name, vendor, value) {
        return Ok(());
    }
    firmware
        .set_authenticated(name, vendor, write)
        .map_err(|_| "firmware refused a key")
}
