//! Boot reports kept in the reports zone of a USB stick, in the format
//! `adkos-report-1`.
//!
//! The zone holds records one after another from its first sector. A record
//! is a header sector, `MAGIC` and then the length of the text as a
//! little-endian `u64`, followed by the text in whole sectors, the last one
//! padded with zeros. The first sector that does not start with `MAGIC` ends
//! the records. Reports are only ever added, never changed or removed.
//!
//! After the length, a header may keep [`Marks`]: the zone's salt, 32
//! random bytes that the first record to keep one draws and every later
//! one repeats, then a keyed tag of the machine, of its PCR 4 and of its
//! PCR 7, each the first 32 bytes of HMAC-SHA-512 under the salt. They are
//! never shown and never leave the stick, so the report can say whether PCR
//! 4 and 7 are the same as on the machine's previous report on that stick,
//! without carrying their values; without the stick they mean nothing, and
//! tags from two sticks never match. Zeros stand for no marks, as in the
//! headers written before them.
//!
//! Attack: pending AUD-3, logic moved to pure functions with host tests and
//! Miri

use alloc::format;
use alloc::vec::Vec;

use adkos_crypto::hmac;
use adkos_protocols::block::{MAX_SECTORS, SECTOR};
use adkos_secure_boot::replay::BOOT_PCRS;
use adkos_serve::block::Disk;

pub const MAGIC: [u8; 16] = *b"adkos-report-1\0\0";
/// The longest text one record holds.
pub const MAX_TEXT: usize = 1 << 20;

/// The bytes of a salt and of each tag.
pub const MARK: usize = 32;
/// Where a header keeps the salt, after the magic and the length, then the
/// tags of the machine, PCR 4 and PCR 7.
const MARKS_AT: usize = 24;

/// The SHA-256 values of PCRs 0 to 7.
pub type BootPcrs = [[u8; 32]; BOOT_PCRS];

/// What a header keeps besides the length; see the module.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Marks {
    pub salt: [u8; MARK],
    pub machine: [u8; MARK],
    pub pcr4: [u8; MARK],
    pub pcr7: [u8; MARK],
}

impl Marks {
    /// The marks of `machine`, a name of the machine and its board, with
    /// the values of its PCRs 0 to 7, under `salt`.
    #[must_use]
    pub fn new(salt: [u8; MARK], machine: &[u8], values: &BootPcrs) -> Self {
        let [_, _, _, _, pcr4, _, _, pcr7] = values;
        let tag = |label: &[u8], value: &[u8]| {
            let mut tag = [0; MARK];
            copy_into(&mut tag, &hmac(&salt, &[label, value]));
            tag
        };
        Self {
            salt,
            machine: tag(b"adkos report machine", machine),
            pcr4: tag(b"adkos report pcr4", pcr4),
            pcr7: tag(b"adkos report pcr7", pcr7),
        }
    }

    fn to_bytes(self) -> [u8; 4 * MARK] {
        let mut bytes = [0; 4 * MARK];
        for (chunk, part) in bytes.as_chunks_mut::<MARK>().0.iter_mut().zip([
            self.salt,
            self.machine,
            self.pcr4,
            self.pcr7,
        ]) {
            chunk.copy_from_slice(&part);
        }
        bytes
    }

    /// The marks `header` keeps, unless its salt is zeros.
    fn from_header(header: &[u8; SECTOR]) -> Option<Self> {
        let part = |index: usize| -> Option<[u8; MARK]> {
            let at = MARKS_AT.checked_add(index.checked_mul(MARK)?)?;
            header.get(at..at.checked_add(MARK)?)?.try_into().ok()
        };
        let salt = part(0).filter(|salt| *salt != [0; MARK])?;
        Some(Self {
            salt,
            machine: part(1)?,
            pcr4: part(2)?,
            pcr7: part(3)?,
        })
    }
}

/// Whether PCR 4 and PCR 7 of `now` are the same as in `before`, the
/// newest earlier marks of the same machine: `same`, `changed`, or `first`
/// when there are none.
#[must_use]
pub fn compared(before: Option<&Marks>, now: &Marks) -> [&'static str; 2] {
    let Some(before) = before else {
        return ["first"; 2];
    };
    let word = |same: bool| if same { "same" } else { "changed" };
    [word(before.pcr4 == now.pcr4), word(before.pcr7 == now.pcr7)]
}

/// What a zone's marks say: the salt its records keep and the newest
/// marks of one machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Found {
    pub salt: [u8; MARK],
    pub newest: Option<Marks>,
}

/// The salt the zone's records keep, from the first that keeps one, and
/// the newest marks among them whose machine tag `machine` gives, under
/// that salt; `None` for a zone without marks.
pub fn marks(
    disk: &mut impl Disk,
    machine: impl Fn([u8; MARK]) -> [u8; MARK],
) -> Result<Option<Found>, Fault> {
    let mut found: Option<(Found, [u8; MARK])> = None;
    let mut at = 0;
    while let Some((length, header)) = read_record(disk, at)? {
        if let Some(kept) = Marks::from_header(&header) {
            let (zone, tag) = found.get_or_insert_with(|| {
                let zone = Found {
                    salt: kept.salt,
                    newest: None,
                };
                (zone, machine(kept.salt))
            });
            if kept.salt == zone.salt && kept.machine == *tag {
                zone.newest = Some(kept);
            }
        }
        at = at.saturating_add(1).saturating_add(sectors_for(length));
    }
    Ok(found.map(|(zone, _)| zone))
}

/// Why a report was not saved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// The zone has no room left for the report.
    Full,
    /// The text is longer than `MAX_TEXT`.
    TooLong,
    /// The disk refused a read, a write or the flush.
    Disk,
}

/// Adds `text` as a new record after the last one, without marks; see
/// [`append_marked`].
pub fn append(disk: &mut impl Disk, text: &[u8]) -> Result<(), Fault> {
    append_marked(disk, text, None)
}

/// Adds `text` as a new record after the last one; on success it is on
/// stable storage. The text and the zeroed sector after it are flushed
/// before the header is written, so a record cut short by a power loss is
/// never found.
pub fn append_marked(
    disk: &mut impl Disk,
    text: &[u8],
    marks: Option<&Marks>,
) -> Result<(), Fault> {
    if text.len() > MAX_TEXT {
        return Err(Fault::TooLong);
    }
    let at = end(disk)?;
    let body = sectors_for(text.len());
    let next = at.saturating_add(1).saturating_add(body);
    if next > disk.sectors() {
        return Err(Fault::Full);
    }
    write_text(disk, at.saturating_add(1), text)?;
    if next < disk.sectors() {
        write_sector(disk, next, &[])?;
    }
    disk.flush().map_err(|_| Fault::Disk)?;
    let mut header = [0; SECTOR];
    let (magic, length) = header.split_at_mut(MAGIC.len());
    magic.copy_from_slice(&MAGIC);
    copy_into(length, &(text.len() as u64).to_le_bytes());
    if let (Some(marks), Some(kept)) = (marks, header.get_mut(MARKS_AT..)) {
        copy_into(kept, &marks.to_bytes());
    }
    write_sector(disk, at, &header)?;
    disk.flush().map_err(|_| Fault::Disk)
}

/// `log` without the lines that the process `id` wrote to the console.
#[must_use]
pub fn leave_out(log: &[u8], id: u64) -> Vec<u8> {
    let theirs = format!("adkos: process {id} says ");
    let mut kept = Vec::with_capacity(log.len());
    for line in log.split_inclusive(|&byte| byte == b'\n') {
        if !line.starts_with(theirs.as_bytes()) {
            kept.extend_from_slice(line);
        }
    }
    kept
}

/// `log` with every MAC address replaced by `<mac>` and every IPv4
/// address by `<ip>`, so a report can be shared without naming the
/// machine's network.
#[must_use]
pub fn scrub(log: &[u8]) -> Vec<u8> {
    let mut kept = Vec::with_capacity(log.len());
    let mut rest = log;
    while let Some(&first) = rest.first() {
        let run = rest.iter().take_while(|&&byte| address_byte(byte)).count();
        let (word, after) = rest.split_at(run.max(1));
        if run == 0 {
            kept.push(first);
        } else {
            scrub_word(word, &mut kept);
        }
        rest = after;
    }
    kept
}

/// Adds `word` to `kept` with its addresses replaced. A sentence's final
/// `.` is not part of an address, and an IPv4 address can be followed by
/// `:port`.
fn scrub_word(word: &[u8], kept: &mut Vec<u8>) {
    let mut body = word;
    while let Some(shorter) = body.strip_suffix(b".") {
        body = shorter;
    }
    if is_mac(body) {
        kept.extend_from_slice(b"<mac>");
    } else {
        for piece in body.split_inclusive(|&byte| byte == b':' || byte == b'-') {
            let (address, separator) = match piece.split_last() {
                Some((&separator @ (b':' | b'-'), address)) => (address, Some(separator)),
                _ => (piece, None),
            };
            kept.extend_from_slice(if is_ipv4(address) { b"<ip>" } else { address });
            kept.extend(separator);
        }
    }
    kept.extend_from_slice(word.get(body.len()..).unwrap_or_default());
}

const fn address_byte(byte: u8) -> bool {
    byte.is_ascii_hexdigit() || matches!(byte, b':' | b'-' | b'.')
}

/// Six pairs of hex digits joined by `:` or `-`.
fn is_mac(word: &[u8]) -> bool {
    let parts: Vec<&[u8]> = word.split(|&byte| byte == b':' || byte == b'-').collect();
    parts.len() == 6
        && parts
            .iter()
            .all(|part| part.len() == 2 && part.iter().all(u8::is_ascii_hexdigit))
}

/// Four decimal numbers up to 255 joined by `.`.
fn is_ipv4(word: &[u8]) -> bool {
    let parts: Vec<&[u8]> = word.split(|&byte| byte == b'.').collect();
    parts.len() == 4
        && parts.iter().all(|part| {
            (1..=3).contains(&part.len())
                && core::str::from_utf8(part)
                    .ok()
                    .and_then(|number| number.parse::<u8>().ok())
                    .is_some()
        })
}

/// The first sector after the last record.
pub fn end(disk: &mut impl Disk) -> Result<u64, Fault> {
    let mut at = 0;
    while let Some(length) = record(disk, at)? {
        at = at.saturating_add(1).saturating_add(sectors_for(length));
    }
    Ok(at)
}

/// The text length of the record that starts at `sector`, if one does and
/// it fits in the zone.
pub fn record(disk: &mut impl Disk, sector: u64) -> Result<Option<usize>, Fault> {
    Ok(read_record(disk, sector)?.map(|(length, _)| length))
}

/// The text length and the header of the record that starts at `sector`,
/// as `record` finds it.
fn read_record(disk: &mut impl Disk, sector: u64) -> Result<Option<(usize, [u8; SECTOR])>, Fault> {
    if sector >= disk.sectors() {
        return Ok(None);
    }
    let mut header = [0; SECTOR];
    disk.transfer(false, sector, &mut header)
        .map_err(|_| Fault::Disk)?;
    let (magic, length) = header.split_at(MAGIC.len());
    let length = length
        .first_chunk()
        .map(|bytes| u64::from_le_bytes(*bytes))
        .and_then(|length| usize::try_from(length).ok())
        .filter(|&length| length <= MAX_TEXT);
    let fits = |length: usize| {
        sector
            .checked_add(1)
            .and_then(|start| start.checked_add(sectors_for(length)))
            .is_some_and(|next| next <= disk.sectors())
    };
    let length = length.filter(|&length| magic == MAGIC && fits(length));
    Ok(length.map(|length| (length, header)))
}

fn write_text(disk: &mut impl Disk, first: u64, text: &[u8]) -> Result<(), Fault> {
    let piece = MAX_SECTORS * SECTOR;
    let mut data = [0; MAX_SECTORS * SECTOR];
    for (chunk, sector) in text.chunks(piece).zip((first..).step_by(MAX_SECTORS)) {
        let whole = chunk.len().next_multiple_of(SECTOR);
        let data = data.get_mut(..whole).ok_or(Fault::Disk)?;
        data.fill(0);
        copy_into(data, chunk);
        disk.transfer(true, sector, data).map_err(|_| Fault::Disk)?;
    }
    Ok(())
}

/// Writes `bytes` at the start of `sector` and zeros over the rest of it.
fn write_sector(disk: &mut impl Disk, sector: u64, bytes: &[u8]) -> Result<(), Fault> {
    let mut data = [0; SECTOR];
    copy_into(&mut data, bytes);
    disk.transfer(true, sector, &mut data)
        .map_err(|_| Fault::Disk)
}

fn sectors_for(length: usize) -> u64 {
    length.div_ceil(SECTOR) as u64
}

fn copy_into(to: &mut [u8], from: &[u8]) {
    for (to, from) in to.iter_mut().zip(from) {
        *to = *from;
    }
}

#[cfg(test)]
#[expect(
    clippy::arithmetic_side_effects,
    reason = "offsets in the tests stay within a few kilobytes"
)]
mod tests {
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
        assert_eq!(append(&mut disk, &[1; 3 * SECTOR]), Ok(()));
        assert_eq!(append(&mut disk, b""), Err(Fault::Full));
        assert_eq!(
            append(&mut disk, &vec![0; MAX_TEXT + 1]),
            Err(Fault::TooLong)
        );
        assert_eq!(texts(&mut disk).len(), 1);
    }

    #[test]
    fn a_header_that_claims_past_the_zone_ends_the_records() {
        let mut disk = Memory(vec![0; 8 * SECTOR]);
        append(&mut disk, b"kept").unwrap();
        disk.0[2 * SECTOR..2 * SECTOR + 16].copy_from_slice(&MAGIC);
        disk.0[2 * SECTOR + 16..2 * SECTOR + 24].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(end(&mut disk), Ok(2));
        disk.0[2 * SECTOR + 16..2 * SECTOR + 24]
            .copy_from_slice(&(6 * SECTOR as u64).to_le_bytes());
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
        let line = b"[tpm]\nfirmware=3.87 build 0.5\nfirmware=255.255 build 255.255\nfirmware=0.0 build 0.0\n";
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

    fn marks_of(disk: &mut Memory, machine: &[u8]) -> Option<([u8; MARK], Option<Marks>)> {
        let found = marks(disk, |salt| Marks::new(salt, machine, &pcrs(0, 0)).machine).unwrap();
        found.map(|found| (found.salt, found.newest))
    }

    #[test]
    fn marks_keep_one_salt_and_find_the_machines_newest_report() {
        let mut disk = Memory(vec![0; 64 * SECTOR]);
        append(&mut disk, b"before marks").unwrap();
        assert_eq!(marks_of(&mut disk, b"laptop"), None);

        let salt = [7; MARK];
        let laptop = Marks::new(salt, b"laptop", &pcrs(1, 1));
        append_marked(&mut disk, b"laptop", Some(&laptop)).unwrap();
        let tower = Marks::new(salt, b"tower", &pcrs(1, 1));
        append_marked(&mut disk, b"tower", Some(&tower)).unwrap();
        let fresh = Marks::new([9; MARK], b"laptop", &pcrs(2, 1));
        append_marked(&mut disk, b"other salt", Some(&fresh)).unwrap();

        assert_eq!(marks_of(&mut disk, b"laptop"), Some((salt, Some(laptop))));
        assert_eq!(marks_of(&mut disk, b"tower"), Some((salt, Some(tower))));
        assert_eq!(marks_of(&mut disk, b"mini"), Some((salt, None)));
        assert_eq!(texts(&mut disk).len(), 4);
    }

    #[test]
    fn marks_compare_pcr_4_and_7_by_their_tags_alone() {
        let salt = [3; MARK];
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
            Marks::new([4; MARK], b"laptop", &pcrs(1, 1)).pcr4
        );
        assert!(
            !before.to_bytes()[MARK..]
                .windows(32)
                .any(|window| window == [1; 32])
        );
    }
}
