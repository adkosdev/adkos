//! The staging partition's limits, [`MAX_ENTRIES`] and [`MAX_PAYLOAD`],
//! driven to the limit, ten times over it and to absurd values. A staging
//! partition lies outside the encrypted volume, so its headers are what
//! anyone with the disk wrote: their counts and lengths are the attacker's.

use adkos_crypto::sha384;
use adkos_secure_boot::staging::{
    self, COPY_OFFSETS, Header, Kind, MAGIC, MAX_ENTRIES, MAX_PAYLOAD, PAYLOADS, SECTOR,
};

/// The key a header's MAC is under.
const KEY: &[u8] = &[0x42; 64];
/// A partition with room for a few small payloads in each half.
const SMALL: u64 = 64 * 1024;
/// Every kind of payload, one each.
const KINDS: [Kind; 4] = [
    Kind::SignedLoader,
    Kind::Database,
    Kind::KeyExchangeKey,
    Kind::PlatformKey,
];

/// Where a header's entry count lies: after the magic and the `u32`
/// generation.
fn count_at() -> usize {
    MAGIC.len().saturating_add(size_of::<u32>())
}

/// Where the first entry lies: after the count byte.
fn first_entry_at() -> usize {
    count_at().saturating_add(1)
}

/// The bytes of a payload's SHA-384, as an entry and a header carry it.
fn digest_len() -> usize {
    sha384(&[]).len()
}

/// The bytes of one encoded entry: its kind, its `u64` offset, its `u32`
/// length and its SHA-384.
fn entry_len() -> usize {
    1_usize
        .saturating_add(size_of::<u64>())
        .saturating_add(size_of::<u32>())
        .saturating_add(digest_len())
}

/// Where the first entry's length lies: after its kind and its offset.
fn first_len_at() -> usize {
    first_entry_at()
        .saturating_add(1)
        .saturating_add(size_of::<u64>())
}

/// Makes the first entry of `body` claim `len` bytes.
fn claim_len(body: &mut [u8], len: u32) {
    let at = first_len_at();
    if let Some(field) = body.get_mut(at..at.saturating_add(size_of::<u32>())) {
        field.copy_from_slice(&len.to_le_bytes());
    }
}

/// Makes the first entry of `body` start at `offset`.
fn claim_offset(body: &mut [u8], offset: u64) {
    let at = first_entry_at().saturating_add(1);
    if let Some(field) = body.get_mut(at..at.saturating_add(size_of::<u64>())) {
        field.copy_from_slice(&offset.to_le_bytes());
    }
}

/// The bytes a header's checksum covers: room for [`MAX_ENTRIES`] entries.
fn body_len() -> usize {
    first_entry_at().saturating_add(MAX_ENTRIES.saturating_mul(entry_len()))
}

/// `header` with its body changed by `change` and its checksum made again,
/// as anyone with the disk can.
fn forge(header: &[u8; SECTOR], change: impl FnOnce(&mut [u8])) -> Option<[u8; SECTOR]> {
    let mut forged = *header;
    let (body, rest) = forged.split_at_mut_checked(body_len())?;
    change(body);
    rest.get_mut(..digest_len())?.copy_from_slice(&sha384(body));
    Some(forged)
}

/// The newest header of a partition of `len` bytes whose first copy is
/// `header` and whose second was never written.
fn newest(header: &[u8], len: u64) -> Option<Header> {
    staging::newest([header, &[0; SECTOR]], len)
}

/// A header staging one small payload, of [`Kind::SignedLoader`], in a
/// partition of `len` bytes.
fn one_payload(len: u64) -> Option<[u8; SECTOR]> {
    let payload: [(Kind, &[u8]); 1] = [(Kind::SignedLoader, b"loader")];
    staging::stage(None, len, &payload, KEY).map(|staged| staged.header)
}

#[test]
fn a_header_holds_max_entries_payloads() {
    let payloads: Vec<(Kind, &[u8])> = KINDS.iter().map(|&kind| (kind, &b"payload"[..])).collect();
    assert_eq!(payloads.len(), MAX_ENTRIES);
    let staged = staging::stage(None, SMALL, &payloads, KEY).unwrap();
    assert_eq!(staged.entries.len(), MAX_ENTRIES);
    let header = newest(&staged.header, SMALL).unwrap();
    assert_eq!(header.entries, staged.entries);
    assert!(header.is_authentic(KEY));
    assert!(header.holds_all(&payloads));
}

#[test]
fn ten_times_max_entries_payloads_are_not_staged() {
    let ten_times = MAX_ENTRIES.saturating_mul(10);
    let payloads: Vec<(Kind, &[u8])> = KINDS
        .iter()
        .cycle()
        .take(ten_times)
        .map(|&kind| (kind, &b"p"[..]))
        .collect();
    assert_eq!(staging::stage(None, u64::MAX, &payloads, KEY), None);
    let within = payloads.get(..MAX_ENTRIES).unwrap();
    assert!(staging::stage(None, SMALL, within, KEY).is_some());
}

#[test]
fn a_header_claiming_up_to_u8_max_entries_is_refused() {
    let header = one_payload(SMALL).unwrap();
    let ten_times = u8::try_from(MAX_ENTRIES.saturating_mul(10)).unwrap();
    let just_over = u8::try_from(MAX_ENTRIES.saturating_add(1)).unwrap();
    for count in [just_over, ten_times, u8::MAX] {
        let forged = forge(&header, |body| body[count_at()] = count).unwrap();
        assert_eq!(newest(&forged, SMALL), None, "count {count}");
        assert_eq!(newest(&forged, u64::MAX), None, "count {count}");
        let copies = COPY_OFFSETS.map(|_| &forged[..]);
        assert_eq!(staging::newest(copies, u64::MAX), None, "count {count}");
    }
    let after = newest(&header, SMALL).unwrap();
    assert_eq!(after.entries.len(), 1);
    assert!(staging::stage(Some(&after), SMALL, &[], KEY).is_some());
}

#[test]
#[ignore = "long: runs in the nightly pass through `cargo xtask limits-long`"]
fn extreme_a_million_payloads_are_refused_before_any_is_read() {
    let million: Vec<(Kind, &[u8])> = KINDS
        .iter()
        .cycle()
        .take(1_000_000)
        .map(|&kind| (kind, &b"p"[..]))
        .collect();
    assert!(million.len() > MAX_ENTRIES);
    assert_eq!(staging::stage(None, u64::MAX, &million, KEY), None);
    let within = million.get(..MAX_ENTRIES).unwrap();
    assert!(staging::stage(None, SMALL, within, KEY).is_some());
}

/// A partition whose halves each hold `payload` bytes after a sector of
/// room.
fn partition_for(payload: u64) -> u64 {
    let half = payload.saturating_add(SECTOR as u64);
    PAYLOADS.saturating_add(half.saturating_mul(2))
}

#[test]
#[cfg_attr(miri, ignore = "hashes two MiB, minutes under Miri")]
fn a_payload_of_max_payload_bytes_is_staged_and_read_back() {
    let len = partition_for(u64::from(MAX_PAYLOAD));
    let payload = vec![0x5a; usize::try_from(MAX_PAYLOAD).unwrap()];
    let staged = staging::stage(None, len, &[(Kind::SignedLoader, &payload)], KEY).unwrap();
    let entry = staged.entries.first().unwrap();
    assert_eq!(entry.len, MAX_PAYLOAD);
    assert!(entry.holds(&payload));
    let header = newest(&staged.header, len).unwrap();
    assert_eq!(header.entry(Kind::SignedLoader), Some(entry));
}

#[test]
fn a_header_claiming_up_to_u32_max_payload_bytes_is_refused() {
    let header = one_payload(SMALL).unwrap();
    let at_limit = forge(&header, |body| claim_len(body, MAX_PAYLOAD)).unwrap();
    let claimed = newest(&at_limit, u64::MAX).unwrap();
    assert_eq!(
        claimed.entries.first().map(|entry| entry.len),
        Some(MAX_PAYLOAD)
    );
    for len in [
        MAX_PAYLOAD.saturating_add(1),
        MAX_PAYLOAD.saturating_mul(10),
        u32::MAX,
    ] {
        let forged = forge(&header, |body| claim_len(body, len)).unwrap();
        assert_eq!(newest(&forged, u64::MAX), None, "length {len}");
        assert_eq!(newest(&forged, SMALL), None, "length {len}");
    }
    let last_sector = u64::MAX - (u64::MAX % SECTOR as u64);
    let wraps = forge(&header, |body| {
        claim_offset(body, last_sector);
        claim_len(body, MAX_PAYLOAD);
    })
    .unwrap();
    assert_eq!(newest(&wraps, u64::MAX), None);
    assert!(newest(&header, SMALL).is_some());
}

#[test]
#[ignore = "long: runs in the nightly pass through `cargo xtask limits-long`"]
fn extreme_ten_times_max_payload_bytes_are_not_staged() {
    let ten_times = usize::try_from(MAX_PAYLOAD.saturating_mul(10)).unwrap();
    let payload = vec![0x5a; ten_times];
    let room = u64::try_from(ten_times).unwrap();
    for len in [partition_for(room), u64::MAX] {
        let refused = staging::stage(None, len, &[(Kind::SignedLoader, &payload)], KEY);
        assert_eq!(refused, None);
    }
    let within = payload
        .get(..usize::try_from(MAX_PAYLOAD).unwrap())
        .unwrap();
    let len = partition_for(u64::from(MAX_PAYLOAD));
    assert!(staging::stage(None, len, &[(Kind::SignedLoader, within)], KEY).is_some());
}
