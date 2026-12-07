//! Boot reports kept in the reports zone of a USB stick, in the format
//! `adkos-report-1`.
//!
//! The zone holds records one after another from its first sector. A record
//! is a header sector, `MAGIC` and then the length of the text as a
//! little-endian `u64`, followed by the text in whole sectors, the last one
//! padded with zeros. The first sector that does not start with `MAGIC` ends
//! the records. Reports are only ever added, never changed or removed.

use alloc::format;
use alloc::vec::Vec;

use adkos_proto::block::{MAX_SECTORS, SECTOR};
use adkos_serve::block::Disk;

pub const MAGIC: [u8; 16] = *b"adkos-report-1\0\0";
/// The longest text one record holds.
pub const MAX_TEXT: usize = 1 << 20;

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

/// Adds `text` as a new record after the last one; on success it is on
/// stable storage. The text and the zeroed sector after it are flushed
/// before the header is written, so a record cut short by a power loss is
/// never found.
pub fn append(disk: &mut impl Disk, text: &[u8]) -> Result<(), Fault> {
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
    Ok(length.filter(|&length| magic == MAGIC && fits(length)))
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
}
