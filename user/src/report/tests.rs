#![expect(
    clippy::arithmetic_side_effects,
    reason = "offsets in the tests stay within a few kilobytes"
)]

extern crate std;

use std::vec;
use std::vec::Vec;

use super::*;
use adkos_abi::Error;

struct Memory(Vec<u8>);

impl Disk for Memory {
    fn sectors(&self) -> u64 {
        (self.0.len() / SECTOR) as u64
    }

    fn transfer(&mut self, write: bool, sector: u64, data: &mut [u8]) -> Result<(), Error> {
        let at = usize::try_from(sector).unwrap() * SECTOR;
        let stored = self
            .0
            .get_mut(at..at + data.len())
            .ok_or(Error::BadAddress)?;
        if write {
            stored.copy_from_slice(data);
        } else {
            data.copy_from_slice(stored);
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Error> {
        Ok(())
    }
}

fn texts(disk: &mut Memory) -> Vec<Vec<u8>> {
    let mut found = Vec::new();
    let mut at = 0;
    while let Some(length) = record(disk, at).unwrap() {
        let start = (usize::try_from(at).unwrap() + 1) * SECTOR;
        found.push(disk.0[start..start + length].to_vec());
        at += 1 + sectors_for(length);
    }
    found
}

/// The values of PCRs 0 to 7 after `loader` ran under `keys`.
fn pcrs(loader: u8, keys: u8) -> BootPcrs {
    let mut values = [[0; 32]; BOOT_PCRS];
    values[4] = [loader; 32];
    values[7] = [keys; 32];
    values
}

#[test]
fn appends_reports_after_the_ones_before() {
    let mut disk = Memory(vec![0; 64 * SECTOR]);
    let long = vec![b'x'; 9 * SECTOR + 3];
    append(&mut disk, b"first boot").unwrap();
    append(&mut disk, &long).unwrap();
    append(&mut disk, b"").unwrap();
    assert_eq!(texts(&mut disk), [b"first boot".to_vec(), long, Vec::new()]);
    assert_eq!(end(&mut disk), Ok(2 + 11 + 1));
}

/// Counts the writes not yet flushed, and refuses a header written
/// while any is.
struct Ordered(Memory, usize);

impl Disk for Ordered {
    fn sectors(&self) -> u64 {
        self.0.sectors()
    }

    fn transfer(&mut self, write: bool, sector: u64, data: &mut [u8]) -> Result<(), Error> {
        if write && data.starts_with(&MAGIC) && self.1 > 0 {
            return Err(Error::BadAddress);
        }
        self.1 += usize::from(write);
        self.0.transfer(write, sector, data)
    }

    fn flush(&mut self) -> Result<(), Error> {
        self.1 = 0;
        Ok(())
    }
}

#[test]
fn flushes_the_text_before_its_header() {
    let mut disk = Ordered(Memory(vec![0; 16 * SECTOR]), 0);
    append(&mut disk, b"first").unwrap();
    append(&mut disk, &[b'y'; 5 * SECTOR]).unwrap();
    assert_eq!(disk.1, 0);
    assert_eq!(texts(&mut disk.0).len(), 2);
}

#[test]
fn refuses_a_report_that_does_not_fit() {
    let mut disk = Memory(vec![0; 4 * SECTOR]);
    assert_eq!(append(&mut disk, &[1; 3 * SECTOR + 1]), Err(Fault::Full));
    assert_eq!(append(&mut disk, &[1; 3 * SECTOR]), Ok(0));
    assert_eq!(append(&mut disk, b""), Err(Fault::Full));
    assert_eq!(
        append(&mut disk, &vec![0; MAX_TEXT + 1]),
        Err(Fault::TooLong)
    );
    assert_eq!(append(&mut disk, &vec![0; MAX_TEXT]), Err(Fault::Full));
    assert_eq!(texts(&mut disk).len(), 1);
}

/// A disk where each of its `sectors` starts a record without text.
struct Promising {
    sectors: u64,
    reads: usize,
}

impl Disk for Promising {
    fn sectors(&self) -> u64 {
        self.sectors
    }

    fn transfer(&mut self, write: bool, _: u64, data: &mut [u8]) -> Result<(), Error> {
        assert!(!write, "a full zone is written");
        self.reads += 1;
        data.fill(0);
        data[..MAGIC.len()].copy_from_slice(&MAGIC);
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Error> {
        Ok(())
    }
}

#[test]
fn a_zone_that_always_promises_one_more_record_is_not_read_for_ever() {
    let mut disk = Promising {
        sectors: u64::MAX,
        reads: 0,
    };
    assert_eq!(append(&mut disk, b"one more"), Err(Fault::Full));
    assert_eq!(disk.reads, MAX_RECORDS);
    assert_eq!(newest(&mut disk), Ok(Some(Vec::new())));
    assert_eq!(marks(&mut disk, |salt| salt), Ok(None));
    assert_eq!(disk.reads, 3 * MAX_RECORDS);
}

#[test]
fn finds_the_start_of_the_newest_report() {
    let mut disk = Memory(vec![0; 32 * SECTOR]);
    assert_eq!(newest(&mut disk), Ok(None));
    append(&mut disk, b"first").unwrap();
    append(&mut disk, b"second").unwrap();
    assert_eq!(newest(&mut disk), Ok(Some(b"second".to_vec())));
    let long: Vec<u8> = (0..=NEWEST).map(|at| at.to_le_bytes()[0]).collect();
    append(&mut disk, &long).unwrap();
    assert_eq!(newest(&mut disk), Ok(Some(long[..NEWEST].to_vec())));
    const { assert!(NEWEST >= 4 << 10, "more than a summary takes") };
    append(&mut disk, b"").unwrap();
    assert_eq!(newest(&mut disk), Ok(Some(Vec::new())));
    let mut none = Memory(Vec::new());
    assert_eq!(newest(&mut none), Ok(None));
}

#[test]
fn a_header_that_claims_past_the_zone_ends_the_records() {
    let mut disk = Memory(vec![0; 8 * SECTOR]);
    append(&mut disk, b"kept").unwrap();
    disk.0[2 * SECTOR..2 * SECTOR + 16].copy_from_slice(&MAGIC);
    disk.0[2 * SECTOR + 16..2 * SECTOR + 24].copy_from_slice(&u64::MAX.to_le_bytes());
    assert_eq!(end(&mut disk), Ok(2));
    disk.0[2 * SECTOR + 16..2 * SECTOR + 24].copy_from_slice(&(6 * SECTOR as u64).to_le_bytes());
    assert_eq!(end(&mut disk), Ok(2));
    append(&mut disk, b"next").unwrap();
    assert_eq!(texts(&mut disk), [b"kept".to_vec(), b"next".to_vec()]);
}

#[test]
fn clears_the_sector_after_a_new_report() {
    let mut disk = Memory(vec![0; 8 * SECTOR]);
    disk.0[2 * SECTOR..2 * SECTOR + 16].copy_from_slice(&MAGIC);
    append(&mut disk, b"one").unwrap();
    assert_eq!(texts(&mut disk), [b"one".to_vec()]);
}

#[test]
fn finds_the_reports_zone_in_the_partition_table() {
    let mut disk = Memory(vec![0; 256 * SECTOR]);
    let mut entries = vec![0; 128 * 128];
    adkos_gpt::entry(&mut entries, 1, adkos_gpt::REPORTS, [7; 16], (100, 219), 0).unwrap();
    let layout = adkos_gpt::Layout {
        current: 1,
        alternate: 255,
        first_usable: 34,
        last_usable: 222,
        entries: 2,
        disk: [9; 16],
    };
    let mut header = [0; SECTOR];
    adkos_gpt::seal(&layout, &mut header, &entries).unwrap();
    disk.0[SECTOR..2 * SECTOR].copy_from_slice(&header);
    disk.0[2 * SECTOR..2 * SECTOR + entries.len()].copy_from_slice(&entries);
    let found = crate::block::find_partition(&mut disk, adkos_gpt::REPORTS);
    assert_eq!(found, Some((100, 120)));
    for sectors in [219, 220, 255] {
        let mut shorter = Memory(disk.0[..sectors * SECTOR].to_vec());
        let found = crate::block::find_partition(&mut shorter, adkos_gpt::REPORTS);
        assert_eq!(found, None, "table of a longer disk, {sectors}");
    }
    assert_eq!(
        crate::block::find_partition(&mut disk, adkos_gpt::SLOT),
        None
    );
    disk.0[SECTOR] ^= 1;
    assert_eq!(
        crate::block::find_partition(&mut disk, adkos_gpt::REPORTS),
        None
    );
}

#[test]
fn keeps_a_tpm_firmware_version() {
    let line =
        b"[tpm]\nfirmware=3.87 build 0.5\nfirmware=255.255 build 255.255\nfirmware=0.0 build 0.0\n";
    assert_eq!(scrub(line), line.to_vec());
}

#[test]
fn leaves_out_the_lines_of_one_process() {
    let log = b"adkos: hello\nadkos: process 9 says recovery key x\nadkos: process 19 says ok\nadkos: process 9 says secret";
    assert_eq!(
        leave_out(log, 9),
        b"adkos: hello\nadkos: process 19 says ok\n".to_vec()
    );
}

#[test]
fn scrubs_network_addresses_and_keeps_the_rest() {
    let log = b"net ok mac=52:54:00:12:34:56 ip=10.0.2.15 mask=255.255.255.0\nnet neighbor 10.0.2.2 mac=52-55-0A-00-02-02.\nnet tcp 10.0.2.2:7 accepted\nclock 2026-12-06 12:49:19 pc-q35-8.2 at 0x1f.300.1";
    assert_eq!(
        scrub(log),
        b"net ok mac=<mac> ip=<ip> mask=<ip>\nnet neighbor <ip> mac=<mac>.\nnet tcp <ip>:7 accepted\nclock 2026-12-06 12:49:19 pc-q35-8.2 at 0x1f.300.1".to_vec()
    );
}

#[test]
fn scrubs_an_address_before_any_punctuation() {
    let log =
        b"52:54:00:12:34:56: lost, 52-54-00-12-34-56- lost, 10.0.2.2: lost, 10.0.2.2-10.0.2.9...";
    assert_eq!(
        scrub(log),
        b"<mac>: lost, <mac>- lost, <ip>: lost, <ip>-<ip>...".to_vec()
    );
}

#[test]
fn keeps_what_only_looks_like_an_address() {
    for kept in [
        "1:2:3:4:5:6",
        "52:54:00:12:34",
        "52:54:00:12:34:5.",
        "a.:b.:c.:d.:e.:0f",
        "0001.2.3.4",
        "256.2.3.4",
        "1.2.3",
        "1.2.3.4.5",
        "1.2..4",
        "a.b.c.d",
    ] {
        assert_eq!(scrub(kept.as_bytes()), kept.as_bytes(), "{kept}");
    }
}

fn marks_of(disk: &mut Memory, machine: &[u8]) -> Option<([u8; MARK], Option<Marks>)> {
    let found = marks(disk, |salt| Marks::new(salt, machine, &pcrs(0, 0)).machine).unwrap();
    found.map(|found| (found.salt, found.newest))
}

/// A salt that differs for each `seed`.
fn salt_from(seed: u8) -> [u8; MARK] {
    core::array::from_fn(|at| seed.wrapping_add(u8::try_from(at).unwrap()))
}

#[test]
fn marks_keep_one_salt_and_find_the_machines_newest_report() {
    let mut disk = Memory(vec![0; 64 * SECTOR]);
    append(&mut disk, b"before marks").unwrap();
    assert_eq!(marks_of(&mut disk, b"laptop"), None);

    let salt = salt_from(7);
    let laptop = Marks::new(salt, b"laptop", &pcrs(1, 1));
    append_marked(&mut disk, b"laptop", Some(&laptop)).unwrap();
    let tower = Marks::new(salt, b"tower", &pcrs(1, 1));
    append_marked(&mut disk, b"tower", Some(&tower)).unwrap();
    let fresh = Marks::new(salt_from(9), b"laptop", &pcrs(2, 1));
    append_marked(&mut disk, b"other salt", Some(&fresh)).unwrap();

    assert_eq!(marks_of(&mut disk, b"laptop"), Some((salt, Some(laptop))));
    assert_eq!(marks_of(&mut disk, b"tower"), Some((salt, Some(tower))));
    assert_eq!(marks_of(&mut disk, b"mini"), Some((salt, None)));
    assert_eq!(texts(&mut disk).len(), 4);
}

#[test]
fn marks_compare_pcr_4_and_7_by_their_tags_alone() {
    let salt = salt_from(3);
    let before = Marks::new(salt, b"laptop", &pcrs(1, 1));
    let updated = Marks::new(salt, b"laptop", &pcrs(2, 1));
    assert_eq!(compared(None, &before), ["first", "first"]);
    assert_eq!(compared(Some(&before), &before), ["same", "same"]);
    assert_eq!(compared(Some(&before), &updated), ["changed", "same"]);
    let enrolled = Marks::new(salt, b"laptop", &pcrs(1, 2));
    assert_eq!(compared(Some(&before), &enrolled), ["same", "changed"]);
    for other in [0, 1, 2, 3, 5, 6] {
        let mut values = pcrs(1, 1);
        values[other] = [9; 32];
        assert_eq!(Marks::new(salt, b"laptop", &values), before, "PCR {other}");
    }
    assert_ne!(
        before.pcr4,
        Marks::new(salt_from(4), b"laptop", &pcrs(1, 1)).pcr4
    );
    assert!(
        !before.to_bytes()[MARK..]
            .windows(32)
            .any(|window| window == [1; 32])
    );
}
