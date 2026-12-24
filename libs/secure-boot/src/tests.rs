extern crate std;

use std::vec::Vec;

use adkos_crypto::sha256;

use super::enrol::{self, Refusal};
use super::measured::NotEnrolled;
use super::{
    RSA_SIZE, SecureBootKey, Time, Update, Variable, authenticode_sha256, certificate_list, der,
    hash_list, image_digest, measured, replay, sign, staging,
};

const OPTIONAL: usize = 0x58;
const CERTIFICATES: usize = 0x18;
const CERTIFICATES_U32: u32 = 0x18;

/// A PE32+ image with two sections listed out of file order, data after
/// them and a certificate table at the end.
#[expect(
    clippy::arithmetic_side_effects,
    reason = "offsets inside a fixed test image"
)]
fn image() -> Vec<u8> {
    let mut image = std::vec![0; 0x200];
    image[..2].copy_from_slice(b"MZ");
    put(&mut image, 0x3c, 0x40);
    image[0x40..0x44].copy_from_slice(b"PE\0\0");
    image[0x46..0x48].copy_from_slice(&2u16.to_le_bytes());
    image[0x54..0x56].copy_from_slice(&240u16.to_le_bytes());
    image[OPTIONAL..OPTIONAL + 2].copy_from_slice(&0x20bu16.to_le_bytes());
    put(&mut image, OPTIONAL + 60, 0x200);
    put(&mut image, OPTIONAL + 64, 0xdead_beef);
    put(&mut image, OPTIONAL + 108, 16);
    let table = OPTIONAL + 240;
    put(&mut image, table + 16, 0x20);
    put(&mut image, table + 20, 0x240);
    put(&mut image, table + 56, 0x40);
    put(&mut image, table + 60, 0x200);
    image.extend(0..0x60u8);
    image.extend([0x55; 0x10]);
    image.extend([0xcc; CERTIFICATES]);
    let at = u32::try_from(image.len() - CERTIFICATES).unwrap();
    put(&mut image, OPTIONAL + 144, at);
    put(&mut image, OPTIONAL + 148, CERTIFICATES_U32);
    image
}

#[expect(
    clippy::arithmetic_side_effects,
    reason = "offsets inside a fixed test image"
)]
fn put(image: &mut [u8], at: usize, value: u32) {
    image[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

#[expect(clippy::arithmetic_side_effects, reason = "pairs of a fixed digest")]
fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

/// Every cut or damaged byte of a log or certificate is tried on the host;
/// Miri, thousands of times slower, tries one in this many.
const MIRI_STRIDE: usize = if cfg!(miri) { 61 } else { 1 };

#[test]
fn the_hash_skips_the_checksum_and_the_certificates_and_orders_sections() {
    let image = image();
    let expected = hex("1414db5c9be901635d47024bd0f44d3ded7bce4e447a323e26b7028e0ef40bda");
    assert_eq!(authenticode_sha256(&image).map(Vec::from), Some(expected));
    let mut other = image.clone();
    put(&mut other, OPTIONAL + 64, 1);
    let last = other.len() - 1;
    other[last] ^= 1;
    assert_eq!(authenticode_sha256(&other), authenticode_sha256(&image));
    other[0x210] ^= 1;
    assert_ne!(authenticode_sha256(&other), authenticode_sha256(&image));
}

#[test]
fn images_that_are_not_whole_pe32_plus_are_refused() {
    let image = image();
    let mut pe32 = image.clone();
    pe32[OPTIONAL] = 0x0b;
    pe32[OPTIONAL + 1] = 1;
    assert_eq!(authenticode_sha256(&pe32), None);
    let mut signature = image.clone();
    signature[0x40] = b'X';
    assert_eq!(authenticode_sha256(&signature), None);
    let mut outside = image.clone();
    put(&mut outside, OPTIONAL + 240 + 20, 0x1_0000);
    assert_eq!(authenticode_sha256(&outside), None);
    let mut too_many = image.clone();
    put(&mut too_many, OPTIONAL + 148, 0x1_0000);
    assert_eq!(authenticode_sha256(&too_many), None);
    assert_eq!(authenticode_sha256(&image[..0x100]), None);
    let mut dos = image.clone();
    dos[0] = b'X';
    assert_eq!(authenticode_sha256(&dos), None);
    let mut few_directories = image.clone();
    put(&mut few_directories, OPTIONAL + 108, 4);
    assert_eq!(authenticode_sha256(&few_directories), None);
    let mut short_headers = image.clone();
    put(&mut short_headers, OPTIONAL + 60, 0x80);
    assert_eq!(authenticode_sha256(&short_headers), None);
}

#[test]
fn the_certificate_table_must_end_the_image_after_the_sections() {
    let image = image();
    let mut early = image.clone();
    put(&mut early, OPTIONAL + 144, 0x250);
    assert_eq!(authenticode_sha256(&early), None);
    let mut unsigned = image[..0x270].to_vec();
    put(&mut unsigned, OPTIONAL + 144, 0);
    put(&mut unsigned, OPTIONAL + 148, 0);
    assert_eq!(authenticode_sha256(&unsigned), authenticode_sha256(&image));
    let mut empty_section = image.clone();
    put(&mut empty_section, OPTIONAL + 240 + 16, 0);
    assert_ne!(authenticode_sha256(&empty_section), None);
    assert_ne!(
        authenticode_sha256(&empty_section),
        authenticode_sha256(&image)
    );
}

/// The test image without its certificate table.
#[expect(clippy::arithmetic_side_effects, reason = "a fixed test image")]
fn unsigned_image() -> Vec<u8> {
    let mut image = image();
    image.truncate(image.len() - CERTIFICATES);
    put(&mut image, OPTIONAL + 144, 0);
    put(&mut image, OPTIONAL + 148, 0);
    image
}

fn key() -> SecureBootKey {
    SecureBootKey::new([0xab; RSA_SIZE])
}

#[test]
fn der_lengths_use_the_fewest_bytes() {
    assert_eq!(der::octets(&[7; 3])[..2], [0x04, 3]);
    assert_eq!(der::octets(&[7; 0x7f])[..2], [0x04, 0x7f]);
    assert_eq!(der::octets(&[7; 0x80])[..3], [0x04, 0x81, 0x80]);
    assert_eq!(der::octets(&[7; 0x100])[..4], [0x04, 0x82, 0x01, 0x00]);
    assert_eq!(der::unsigned(&[0, 0, 0x7f]), [0x02, 1, 0x7f]);
    assert_eq!(der::unsigned(&[0x80]), [0x02, 2, 0, 0x80]);
    assert_eq!(der::unsigned(&[0, 0]), [0x02, 1, 0]);
    assert_eq!(der::unsigned(&[]), [0x02, 1, 0]);
}

#[test]
fn der_sets_sort_their_elements() {
    let set = der::set_of(&[&der::small(2), &der::null(), &der::small(1)]);
    assert_eq!(set, [0x31, 8, 0x02, 1, 1, 0x02, 1, 2, 0x05, 0]);
}

#[test]
fn the_certificate_and_attributes_match_the_checked_encoding() {
    let certificate = key().certificate(&[0x5a; RSA_SIZE]);
    let to_sign_size = usize::from(u16::from_be_bytes([certificate[6], certificate[7]]));
    let to_sign = &certificate[4..8 + to_sign_size];
    assert_eq!(sha256(to_sign), key().certificate_digest());
    let [content_type, message_digest] = sign::attributes(&[0x11; 32]);
    let attributes = der::set_of(&[&content_type, &message_digest]);
    for (bytes, digest) in [
        (
            to_sign,
            "c6153664dbdde6ec8d37affa56efe4064fee34fa4ff5cdbe269fd26b04df5069",
        ),
        (
            &certificate[..],
            "76ebfb23c1955e79e963a858fd41ed2b8bd1ec562cef02a474dc892221a813d7",
        ),
        (
            &attributes[..],
            "3c03a1e1b43f953e10299e958dd2eb33bfcd9a2a58d083b267bb35dcfe542a83",
        ),
    ] {
        assert_eq!(sha256(bytes).to_vec(), hex(digest));
    }
}

/// The signature of `image`, with fixed values for the key's signatures.
fn sign(image: &[u8]) -> Option<Vec<u8>> {
    key().signed_image(image, &[0x5a; RSA_SIZE], &[0xa5; RSA_SIZE])
}

#[test]
fn signing_appends_a_certificate_table_and_keeps_the_hash() {
    for machine in [0x8664u16, 0xaa64] {
        let mut image = unsigned_image();
        image[0x44..0x46].copy_from_slice(&machine.to_le_bytes());
        let signed = sign(&image).unwrap();
        assert_eq!(authenticode_sha256(&signed), authenticode_sha256(&image));
        assert_eq!(signed[..OPTIONAL + 144], image[..OPTIONAL + 144]);
        assert!(signed.len().is_multiple_of(8));
        let table = u32::try_from(image.len()).unwrap();
        let size = u32::try_from(signed.len() - image.len()).unwrap();
        assert_eq!(signed[OPTIONAL + 144..OPTIONAL + 148], table.to_le_bytes());
        assert_eq!(signed[OPTIONAL + 148..OPTIONAL + 152], size.to_le_bytes());
        let header = &signed[image.len()..image.len() + 8];
        assert_eq!(header, [size.to_le_bytes(), [0, 2, 2, 0]].concat());
        assert!(image_digest(&image).is_some());
        assert!(image_digest(&signed).is_none());
    }
}

/// EDK2 reads the signature with a fixed layout: a two-byte length at the
/// start, the `SignedData` type at 4 and the digest algorithm at 32.
#[test]
fn the_signature_has_the_layout_edk2_reads() {
    let image = unsigned_image();
    let signed = sign(&image).unwrap();
    let signature = &signed[image.len() + 8..];
    assert_eq!(signature[..2], [0x30, 0x82]);
    assert_eq!(signature[4..6], [0x06, 0x09]);
    let sha256_oid = [
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
    ];
    assert_eq!(signature[30..41], sha256_oid);
}

#[test]
fn signing_refuses_a_signed_or_unaligned_image() {
    assert!(sign(&image()).is_none());
    assert!(image_digest(&image()).is_none());
    let mut unaligned = unsigned_image();
    unaligned.push(0);
    assert!(sign(&unaligned).is_none());
    assert!(image_digest(&unaligned).is_none());
    assert!(sign(b"MZ").is_none());
    assert!(sign(&[]).is_none());
}

#[test]
fn only_the_keys_own_certificate_gives_its_signature() {
    let key = key();
    let certificate = key.certificate(&[0x5a; RSA_SIZE]);
    assert_eq!(
        key.certificate_signature(&certificate),
        Some([0x5a; RSA_SIZE])
    );
    let other = SecureBootKey::new([0xcd; RSA_SIZE]).certificate(&[0x5a; RSA_SIZE]);
    assert_eq!(key.certificate_signature(&other), None);
    assert_eq!(key.certificate_signature(&certificate[1..]), None);
    assert_eq!(key.certificate_signature(&[]), None);
}

fn time() -> Time {
    Time::new(2026, 12, 7, 16, 5, 9).unwrap()
}

/// `EFI_TIME` for [`time`]: padding, nanoseconds, time zone and daylight
/// are zero.
const TIME_BYTES: &str = "ea070c07100509000000000000000000";

#[test]
fn a_time_stamp_is_a_real_date() {
    assert!(Time::new(2024, 2, 29, 23, 59, 59).is_some());
    assert!(Time::new(2000, 2, 29, 0, 0, 0).is_some());
    assert_eq!(Time::new(1900, 2, 29, 0, 0, 0), None);
    assert_eq!(Time::new(2026, 2, 29, 0, 0, 0), None);
    assert_eq!(Time::new(2026, 4, 31, 0, 0, 0), None);
    assert_eq!(Time::new(2026, 13, 1, 0, 0, 0), None);
    assert_eq!(Time::new(2026, 0, 1, 0, 0, 0), None);
    assert_eq!(Time::new(2026, 1, 0, 0, 0, 0), None);
    assert_eq!(Time::new(2026, 1, 1, 24, 0, 0), None);
    assert_eq!(Time::new(2026, 1, 1, 0, 60, 0), None);
    assert_eq!(Time::new(2026, 1, 1, 0, 0, 60), None);
    assert_eq!(Time::new(1899, 12, 31, 0, 0, 0), None);
    assert_eq!(Time::new(10000, 1, 1, 0, 0, 0), None);
}

#[test]
fn an_enrolment_is_stamped_by_a_sane_clock_and_never_before_2026() {
    let earliest = Time::new(2026, 1, 1, 0, 0, 0).unwrap();
    let stamp = |clock| Time::of_enrolment(Some(clock), None);
    assert_eq!(stamp(20_261_207_160_509), time());
    assert_eq!(
        stamp(20_260_101_000_001),
        Time::new(2026, 1, 1, 0, 0, 1).unwrap()
    );
    assert_eq!(Time::of_enrolment(None, None), earliest);
    assert_eq!(Time::of_enrolment(None, Some(time())), time());
    for (clock, kept) in [(20_261_207_160_508, true), (20_261_207_160_510, false)] {
        let stamp = Time::of_enrolment(Some(clock), Some(time()));
        assert_eq!(stamp == time(), kept, "{clock}");
        assert!(stamp >= time(), "{clock}");
    }
    for unusable in [
        0,
        20_251_231_235_959,
        20_261_307_160_509,
        20_260_229_000_000,
        100_000_101_000_000,
        u64::MAX,
    ] {
        assert_eq!(stamp(unusable), earliest, "{unusable}");
    }
}

#[test]
fn stamps_of_the_same_date_share_a_day() {
    let noon = |year, month, day| Time::new(year, month, day, 12, 0, 0).unwrap();
    assert!(time().same_day(noon(2026, 12, 7)));
    for other in [noon(2025, 12, 7), noon(2026, 11, 7), noon(2026, 12, 8)] {
        assert!(!time().same_day(other));
    }
}

#[test]
fn an_update_signs_name_vendor_attributes_time_and_value() {
    let cases = [
        (
            Variable::PlatformKey,
            "50004b00",
            "61dfe48bca93d211aa0d00e098032b8c",
        ),
        (
            Variable::KeyExchangeKey,
            "4b0045004b00",
            "61dfe48bca93d211aa0d00e098032b8c",
        ),
        (
            Variable::Database,
            "64006200",
            "cbb219d73a3d9645a3bcdad00e67656f",
        ),
    ];
    for (variable, name, vendor) in cases {
        let update = Update {
            variable,
            time: time(),
            value: std::vec![1, 2, 3],
        };
        let signed = [
            hex(name),
            hex(vendor),
            std::vec![0x27, 0, 0, 0],
            hex(TIME_BYTES),
            std::vec![1, 2, 3],
        ]
        .concat();
        assert_eq!(update.digest(), sha256(&signed));
    }
}

#[test]
fn signature_lists_hold_entries_of_one_size_owned_by_adkos() {
    let owner = hex("b706b605ddb6074e897ab63aac8d3635");
    let list = certificate_list(b"cert").unwrap();
    assert_eq!(list[..16], hex("a159c0a5e494a74a87b5ab155c2bf072"));
    assert_eq!(list[16..28], [48, 0, 0, 0, 0, 0, 0, 0, 20, 0, 0, 0]);
    assert_eq!(list[28..44], owner);
    assert_eq!(&list[44..], b"cert");
    let hashes = hash_list(&[[1; 32], [2; 32]]).unwrap();
    assert_eq!(hashes.len(), 124);
    assert_eq!(hashes[..16], hex("2616c4c14c509240aca941f936934328"));
    assert_eq!(hashes[16..28], [124, 0, 0, 0, 0, 0, 0, 0, 48, 0, 0, 0]);
    assert_eq!(hashes[28..44], owner);
    assert_eq!(hashes[44..76], [1; 32]);
    assert_eq!(hashes[76..92], owner);
    assert_eq!(hashes[92..], [2; 32]);
    assert_eq!(hash_list(&[]), None);
    assert_eq!(certificate_list(&[]), None);
}

#[test]
fn an_authenticated_update_puts_the_signed_data_between_time_and_value() {
    let update = Update {
        variable: Variable::PlatformKey,
        time: time(),
        value: certificate_list(b"cert").unwrap(),
    };
    let bytes = key()
        .authenticated_update(&update, &[0x5a; RSA_SIZE], &[0xa5; RSA_SIZE])
        .unwrap();
    assert_eq!(bytes[..16], hex(TIME_BYTES));
    let size = usize::try_from(u32::from_le_bytes(bytes[16..20].try_into().unwrap())).unwrap();
    assert_eq!(bytes[20..24], [0, 2, 0xf1, 0x0e]);
    assert_eq!(bytes[24..40], hex("9dd2af4adf68ee498aa9347d375665a7"));
    assert_eq!(bytes[16 + size..], update.value);
    let signed_data = &bytes[40..16 + size];
    assert!(signed_data.ends_with(&[0xa5; RSA_SIZE]));
    // EDK2's AuthVariableLib takes a SignedData with a two-byte length,
    // version 1 and SHA-256 as its only digest algorithm, at fixed offsets.
    assert_eq!(signed_data[..2], [0x30, 0x82]);
    let length = usize::from(u16::from_be_bytes([signed_data[2], signed_data[3]]));
    assert_eq!(length + 4, signed_data.len());
    assert_eq!(
        signed_data[4..24],
        hex("020101310f300d06096086480165030402010500")
    );
    assert_eq!(signed_data[13..22], hex("608648016503040201"));
    // No signed attributes: the signer's digest algorithm is followed
    // directly by rsaEncryption.
    let signer_tail = hex("300d06096086480165030402010500300d06092a864886f70d010101050004820100");
    assert!(
        signed_data
            .windows(signer_tail.len())
            .any(|window| window == signer_tail)
    );
}

const STAGING_LEN: u64 = 64 * 1024;
/// The key `users` derives from the volume key to authenticate staging.
const STAGING_KEY: &[u8] = &[0x42; 64];
/// Where a header's checksum starts: magic, generation, count and four
/// entries.
const STAGING_BODY: usize = 14 + 4 + 1 + 4 * 61;

/// A staging partition in memory.
struct Disk(Vec<u8>);

#[expect(
    clippy::arithmetic_side_effects,
    reason = "offsets inside a small test disk"
)]
impl Disk {
    fn new() -> Self {
        Self(std::vec![0; usize::try_from(STAGING_LEN).unwrap()])
    }

    fn write(&mut self, offset: u64, bytes: &[u8]) {
        let at = usize::try_from(offset).unwrap();
        self.0[at..at + bytes.len()].copy_from_slice(bytes);
    }

    fn read(&self, offset: u64, len: usize) -> &[u8] {
        let at = usize::try_from(offset).unwrap();
        &self.0[at..at + len]
    }

    fn newest(&self) -> Option<staging::Header> {
        let copies = staging::COPY_OFFSETS.map(|offset| self.read(offset, staging::SECTOR));
        staging::newest(copies, STAGING_LEN)
    }

    /// Writes `staged`'s payloads, then its header when `header` is set.
    fn apply(&mut self, staged: &staging::Staged, payloads: &[&[u8]], header: bool) {
        for (entry, payload) in staged.entries.iter().zip(payloads) {
            self.write(entry.offset, payload);
        }
        if header {
            self.write(staged.header_offset, &staged.header);
        }
    }

    /// Whether every payload of the newest header reads back whole.
    fn whole(&self) -> bool {
        self.newest()
            .unwrap()
            .entries
            .iter()
            .all(|entry| entry.holds(self.read(entry.offset, usize::try_from(entry.len).unwrap())))
    }
}

/// `header` with its body changed by `change` and its checksum made again,
/// as someone with the disk would.
fn forge(header: &[u8; staging::SECTOR], change: impl FnOnce(&mut [u8])) -> [u8; staging::SECTOR] {
    let mut forged = *header;
    change(&mut forged[..STAGING_BODY]);
    let digest = adkos_crypto::sha384(&forged[..STAGING_BODY]);
    forged[STAGING_BODY..STAGING_BODY + 48].copy_from_slice(&digest);
    forged
}

#[test]
fn staging_alternates_copies_and_halves() {
    use staging::Kind;
    let mut disk = Disk::new();
    assert_eq!(disk.newest(), None);
    let first = staging::stage(
        None,
        STAGING_LEN,
        &[(Kind::SignedLoader, b"loader")],
        STAGING_KEY,
    )
    .unwrap();
    assert_eq!((first.copy, first.header_offset), (0, 0));
    assert_eq!(first.entries[0].offset, staging::PAYLOADS);
    disk.apply(&first, &[b"loader"], true);
    let newest = disk.newest().unwrap();
    assert_eq!((newest.copy, newest.generation), (0, 0));
    assert!(disk.whole());
    assert!(!newest.entries[0].holds(b"loadex"));

    let payloads: [(Kind, &[u8]); 2] = [(Kind::Database, b"db"), (Kind::PlatformKey, b"pk")];
    let second = staging::stage(Some(&newest), STAGING_LEN, &payloads, STAGING_KEY).unwrap();
    let half = staging::PAYLOADS + (STAGING_LEN - staging::PAYLOADS) / 2;
    assert_eq!((second.copy, second.header_offset), (1, 4096));
    let offsets: Vec<u64> = second.entries.iter().map(|entry| entry.offset).collect();
    assert_eq!(offsets, [half, half + 512]);

    disk.apply(&second, &[b"db", b"pk"], false);
    assert_eq!(disk.newest(), Some(newest), "payloads alone change nothing");
    assert!(disk.whole());
    disk.apply(&second, &[], true);
    let newest = disk.newest().unwrap();
    assert_eq!((newest.copy, newest.generation), (1, 1));
    assert_eq!(
        (second.generation, newest.entries.clone()),
        (1, second.entries)
    );
    assert!(disk.whole());
    assert!(newest.holds_all(&payloads));
    assert!(!newest.holds_all(&payloads[..1]));
    assert!(!newest.holds_all(&[(Kind::Database, b"db"), (Kind::PlatformKey, b"pK")]));
    assert!(!newest.holds_all(&[(Kind::PlatformKey, b"db"), (Kind::Database, b"pk")]));

    let third = staging::stage(Some(&newest), STAGING_LEN, &[], STAGING_KEY).unwrap();
    assert_eq!((third.copy, third.entries.len()), (0, 0));
}

#[test]
fn staging_survives_a_torn_header() {
    use staging::Kind;
    let mut disk = Disk::new();
    let first = staging::stage(
        None,
        STAGING_LEN,
        &[(Kind::SignedLoader, b"old")],
        STAGING_KEY,
    )
    .unwrap();
    disk.apply(&first, &[b"old"], true);
    let second = staging::stage(
        disk.newest().as_ref(),
        STAGING_LEN,
        &[(Kind::SignedLoader, b"new")],
        STAGING_KEY,
    )
    .unwrap();
    disk.apply(&second, &[b"new"], false);
    disk.write(second.header_offset, &second.header[..100]);
    let newest = disk.newest().unwrap();
    assert_eq!((newest.copy, newest.generation), (0, 0));
    assert!(disk.whole());
}

#[test]
fn staging_refuses_bad_plans() {
    use staging::Kind;
    let big = std::vec![0; usize::try_from(STAGING_LEN).unwrap() / 2];
    assert_eq!(
        staging::stage(
            None,
            STAGING_LEN,
            &[(Kind::SignedLoader, &big)],
            STAGING_KEY
        ),
        None
    );
    let huge = std::vec![0; usize::try_from(staging::MAX_PAYLOAD).unwrap() + 1];
    assert_eq!(
        staging::stage(None, u64::MAX, &[(Kind::SignedLoader, &huge)], STAGING_KEY),
        None
    );
    assert_eq!(
        staging::stage(None, staging::PAYLOADS - 1, &[], STAGING_KEY),
        None
    );
    let twice: [(Kind, &[u8]); 2] = [(Kind::Database, b"a"), (Kind::Database, b"b")];
    assert_eq!(staging::stage(None, STAGING_LEN, &twice, STAGING_KEY), None);
    let five: [(Kind, &[u8]); 5] = [
        (Kind::SignedLoader, b"a"),
        (Kind::Database, b"b"),
        (Kind::KeyExchangeKey, b"c"),
        (Kind::PlatformKey, b"d"),
        (Kind::SignedLoader, b"e"),
    ];
    assert_eq!(staging::stage(None, STAGING_LEN, &five, STAGING_KEY), None);
    let last = staging::Header {
        copy: 0,
        generation: u32::MAX,
        entries: Vec::new(),
        mac: [0; 32],
    };
    assert_eq!(
        staging::stage(Some(&last), STAGING_LEN, &[], STAGING_KEY),
        None
    );
}

#[test]
fn staging_refuses_hostile_headers() {
    use staging::Kind;
    let payloads: [(Kind, &[u8]); 2] = [(Kind::Database, b"db"), (Kind::PlatformKey, b"pk")];
    let staged = staging::stage(None, STAGING_LEN, &payloads, STAGING_KEY).unwrap();
    let mut disk = Disk::new();
    disk.write(0, &staged.header);
    assert!(disk.newest().is_some());
    assert_eq!(
        staging::newest([&staged.header, &[]], staging::PAYLOADS + 512),
        None
    );

    let mut flipped = staged.header;
    flipped[20] ^= 1;
    // Entries start after the magic, the generation and the count; an
    // entry is its kind, its offset (8 bytes), its length (4) and digest.
    let first = 14 + 4 + 1;
    let second = first + 61;
    let hostile: [[u8; staging::SECTOR]; 8] = [
        flipped,
        forge(&staged.header, |body| body[0] = b'b'),
        forge(&staged.header, |body| body[first - 1] = 5),
        forge(&staged.header, |body| body[first] = 9),
        forge(&staged.header, |body| body[second] = Kind::Database as u8),
        forge(&staged.header, |body| body[first + 1] |= 1),
        forge(&staged.header, |body| body[first + 1..first + 9].fill(0xff)),
        forge(&staged.header, |body| {
            body[first + 9..first + 13].fill(0xff);
        }),
    ];
    for header in hostile {
        assert_eq!(staging::newest([&header, &[0; 512]], STAGING_LEN), None);
        assert_eq!(staging::newest([&header, &[0; 512]], u64::MAX), None);
    }
    let past_half = forge(&staged.header, |body| {
        let in_the_other_half = (STAGING_LEN - 1024).to_le_bytes();
        body[first + 1..first + 9].copy_from_slice(&in_the_other_half);
    });
    assert_eq!(staging::newest([&past_half, &[]], STAGING_LEN), None);
    let wrong_half = staging::newest([&[0; 512], &staged.header], STAGING_LEN);
    assert_eq!(wrong_half, None);
}

#[test]
fn only_the_staging_key_authenticates_a_header() {
    use staging::Kind;
    let payloads: [(Kind, &[u8]); 2] = [(Kind::Database, b"db"), (Kind::PlatformKey, b"pk")];
    let staged = staging::stage(None, STAGING_LEN, &payloads, STAGING_KEY).unwrap();
    let mut disk = Disk::new();
    disk.write(0, &staged.header);
    let header = disk.newest().unwrap();
    assert!(header.is_authentic(STAGING_KEY));
    assert!(!header.is_authentic(&[0x43; 64]));
    assert_eq!(header.entry(Kind::PlatformKey), Some(&staged.entries[1]));
    assert_eq!(header.entry(Kind::KeyExchangeKey), None);

    let other_db = forge(&staged.header, |body| {
        let digest = adkos_crypto::sha384(b"DB");
        body[14 + 4 + 1 + 13..14 + 4 + 1 + 61].copy_from_slice(&digest);
    });
    let forged = staging::newest([&other_db, &[0; 512]], STAGING_LEN).unwrap();
    assert!(forged.holds_all(&[(Kind::Database, b"DB"), (Kind::PlatformKey, b"pk")]));
    assert!(!forged.is_authentic(STAGING_KEY));
    let mut wrong_mac = staged.header;
    wrong_mac[STAGING_BODY + 48] ^= 1;
    let damaged = staging::newest([&wrong_mac, &[0; 512]], STAGING_LEN).unwrap();
    assert!(!damaged.is_authentic(STAGING_KEY));
}

/// Someone with the disk forges the other copy with the last generation:
/// staging still goes on from the newest header under the key.
#[test]
fn a_forged_newest_header_cannot_stop_staging() {
    use staging::Kind;
    let loader: [(Kind, &[u8]); 1] = [(Kind::SignedLoader, b"loader")];
    let mut disk = Disk::new();
    let first = staging::stage(None, STAGING_LEN, &loader, STAGING_KEY).unwrap();
    disk.apply(&first, &[b"loader"], true);
    let second = staging::stage(disk.newest().as_ref(), STAGING_LEN, &loader, STAGING_KEY);
    let last = forge(&second.unwrap().header, |body| body[14..18].fill(0xff));
    disk.write(staging::COPY_OFFSETS[1], &last);
    let forged = disk.newest().unwrap();
    assert_eq!(forged.generation, u32::MAX);
    assert_eq!(
        staging::stage(Some(&forged), STAGING_LEN, &loader, STAGING_KEY),
        None
    );

    let copies = staging::COPY_OFFSETS.map(|offset| disk.read(offset, staging::SECTOR));
    let newest = staging::newest_authentic(copies, STAGING_LEN, STAGING_KEY).unwrap();
    assert_eq!((newest.copy, newest.generation), (0, 0));
    let next = staging::stage(Some(&newest), STAGING_LEN, &loader, STAGING_KEY).unwrap();
    assert_eq!((next.copy, next.generation), (1, 1));
    assert_eq!(
        staging::newest_authentic(copies, STAGING_LEN, &[0x43; 64]),
        None
    );
}

/// A PCR, an event type and digests, each an algorithm and the byte it
/// repeats.
type Event<'a> = (u32, u32, &'a [(u16, u8)]);

/// A crypto-agile event log: the `TCG_PCClientPCREvent` that starts it,
/// then one `TCG_PCR_EVENT2` for each event given, with `app` as its data.
fn event_log(events: &[Event<'_>]) -> Vec<u8> {
    let with_data: Vec<_> = events.iter().map(|&event| (event, &b"app"[..])).collect();
    event_log_with(&with_data)
}

/// A crypto-agile event log of events with their data.
fn event_log_with(events: &[(Event<'_>, &[u8])]) -> Vec<u8> {
    let mut log = std::vec![0; 28];
    log.extend_from_slice(&2u32.to_le_bytes());
    log.extend_from_slice(&[7, 7]);
    for ((pcr, kind, digests), data) in events {
        log.extend_from_slice(&pcr.to_le_bytes());
        log.extend_from_slice(&kind.to_le_bytes());
        log.extend_from_slice(&u32::try_from(digests.len()).unwrap().to_le_bytes());
        for &(id, byte) in *digests {
            let size = adkos_bootinfo::digest_size(id).unwrap();
            log.extend_from_slice(&id.to_le_bytes());
            log.extend(core::iter::repeat_n(byte, size));
        }
        log.extend_from_slice(&u32::try_from(data.len()).unwrap().to_le_bytes());
        log.extend_from_slice(data);
    }
    log
}

/// A `UEFI_IMAGE_LOAD_EVENT` whose device path holds `nodes`, each a type
/// and subtype with two bytes of its own, then the end node.
fn image_load(nodes: &[[u8; 2]]) -> Vec<u8> {
    let mut path = Vec::new();
    for [kind, subtype] in nodes {
        path.extend_from_slice(&[*kind, *subtype, 6, 0, 0, 0]);
    }
    path.extend_from_slice(&[0x7f, 0xff, 4, 0]);
    image_load_path(&path)
}

const APPLICATION: u32 = 0x8000_0003;
const SHA1: u16 = 0x0004;
const SHA256: u16 = 0x000b;

#[test]
fn the_measured_loader_is_the_last_application_in_pcr_4() {
    let log = event_log(&[
        (4, APPLICATION, &[(SHA1, 1), (SHA256, 2)]),
        (7, APPLICATION, &[(SHA256, 3)]),
        (4, 0x8000_0007, &[(SHA256, 4)]),
        (4, APPLICATION, &[(SHA1, 5), (SHA256, 6)]),
        (5, 0x0000_0004, &[(SHA256, 7)]),
    ]);
    assert_eq!(measured::last_application(&log), Some([6; 32]));
}

#[test]
fn no_loader_is_measured_without_a_sha256_application_or_a_whole_log() {
    assert_eq!(measured::last_application(&event_log(&[])), None);
    let other = event_log(&[(7, APPLICATION, &[(SHA256, 3)])]);
    assert_eq!(measured::last_application(&other), None);
    let sha1_only = event_log(&[(4, APPLICATION, &[(SHA1, 1)])]);
    assert_eq!(measured::last_application(&sha1_only), None);
    let log = event_log(&[(4, APPLICATION, &[(SHA256, 2)])]);
    assert_eq!(measured::last_application(&log[..log.len() - 1]), None);
    assert_eq!(measured::last_application(&[]), None);
}

#[test]
fn a_loader_passes_only_when_its_authenticode_hash_was_measured() {
    let loader = image();
    let hash = authenticode_sha256(&loader).unwrap();
    let mut log = event_log(&[(4, APPLICATION, &[(SHA256, 0)])]);
    let digest_at = log.len() - 7 - 32;
    log[digest_at..digest_at + 32].copy_from_slice(&hash);
    assert_eq!(measured::check(&log, &loader), Ok(()));
    let other = event_log(&[(4, APPLICATION, &[(SHA256, 9)])]);
    assert_eq!(
        measured::check(&other, &loader),
        Err("not the one measured")
    );
    assert_eq!(
        measured::check(&log, b"MZ not an image"),
        Err("not an image")
    );
    assert_eq!(measured::check(&log, &[]), Err("none"));
    assert_eq!(measured::check(&[], &loader), Err("none"));
}

#[test]
fn a_damaged_event_log_never_panics() {
    let log = event_log(&[
        (4, APPLICATION, &[(SHA1, 1), (SHA256, 2)]),
        (7, 0x8000_0007, &[(SHA256, 3)]),
    ]);
    for len in 0..log.len() {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "any answer will do; the test is that a damaged log never panics"
        )]
        let _ = measured::last_application(&log[..len]);
    }
    for at in 0..log.len() {
        for byte in [0, 1, 0x7f, 0xff] {
            let mut damaged = log.clone();
            damaged[at] = byte;
            #[expect(
                clippy::let_underscore_must_use,
                reason = "any answer will do; the test is that a damaged log never panics"
            )]
            let _ = measured::last_application(&damaged);
        }
    }
}

const DRIVER: u32 = 0x8000_0004;

const ACPI: [u8; 2] = [2, 1];
const PCI: [u8; 2] = [1, 1];
const ROM_OFFSET: [u8; 2] = [4, 8];
const FILE_PATH: [u8; 2] = [4, 4];

#[test]
fn option_roms_are_the_drivers_loaded_from_a_cards_rom_into_pcr_2() {
    let rom = image_load(&[ACPI, PCI, ROM_OFFSET]);
    let file = image_load(&[ACPI, PCI, FILE_PATH]);
    let log = event_log_with(&[
        ((2, DRIVER, &[(SHA1, 1), (SHA256, 2)]), &rom),
        ((2, DRIVER, &[(SHA1, 3)]), &rom),
        ((4, DRIVER, &[(SHA256, 4)]), &rom),
        ((2, APPLICATION, &[(SHA256, 5)]), &rom),
        ((2, DRIVER, &[(SHA256, 6)]), &file),
        ((2, DRIVER, &[(SHA256, 7)]), &image_load(&[PCI])),
        ((2, 0x8000_0005, &[(SHA256, 8)]), &rom),
        ((2, DRIVER, &[(SHA256, 2)]), &rom),
        ((2, DRIVER, &[(SHA256, 9)]), b"short"),
    ]);
    assert_eq!(measured::option_roms(&log), [[2; 32], [8; 32]]);
    assert!(measured::option_roms(&log[..log.len() - 1]).is_empty());
}

#[test]
fn enrolment_signs_the_loader_then_db_kek_and_pk_in_that_order() {
    let loader = unsigned_image();
    let rom = image_load(&[PCI, ROM_OFFSET]);
    let log = event_log_with(&[((2, DRIVER, &[(SHA256, 6)]), &rom)]);
    let mut digests = Vec::new();
    let payloads = enrol::payloads(
        &key(),
        &[0x5a; RSA_SIZE],
        (&loader, &log),
        time(),
        |digest| {
            digests.push(*digest);
            Ok::<_, ()>([0xa5; RSA_SIZE])
        },
    )
    .unwrap();
    let kinds: Vec<_> = payloads.iter().map(|(kind, _)| *kind).collect();
    assert_eq!(
        kinds,
        [
            staging::Kind::SignedLoader,
            staging::Kind::Database,
            staging::Kind::KeyExchangeKey,
            staging::Kind::PlatformKey
        ]
    );
    assert_eq!(Some(payloads[0].1.clone()), sign(&loader));
    assert_eq!(digests.len(), 4);
    assert_eq!(digests[0], image_digest(&loader).unwrap());
    let rom = hash_list(&[[6; 32]]).unwrap();
    assert!(payloads[1].1.ends_with(&rom));
    assert!(!payloads[2].1.ends_with(&rom));
    assert_eq!(payloads[2].1.len(), payloads[3].1.len());
}

#[test]
fn enrolment_stops_at_a_signing_failure_or_an_unsignable_loader() {
    let sign = |_: &[u8; 32]| Err::<[u8; RSA_SIZE], _>("tpm");
    let refused = enrol::payloads(
        &key(),
        &[0; RSA_SIZE],
        (&unsigned_image(), &[]),
        time(),
        sign,
    );
    assert_eq!(refused, Err(Refusal::Sign("tpm")));
    let sign = |_: &[u8; 32]| Ok::<_, ()>([0; RSA_SIZE]);
    let refused = enrol::payloads(&key(), &[0; RSA_SIZE], (&image(), &[]), time(), sign);
    assert_eq!(refused, Err(Refusal::Unsignable));
}

#[test]
fn a_loader_becomes_its_signed_copy_in_place_tail_first() {
    let own = unsigned_image();
    let signed = sign(&own).unwrap();
    let plan = enrol::in_place(&own, &signed).unwrap();
    assert_eq!((plan.tail_at, plan.tail), (own.len(), &signed[own.len()..]));
    let mut file = own.clone();
    file.extend_from_slice(plan.tail);
    file[plan.directory_at..plan.directory_at + 8].copy_from_slice(plan.directory);
    assert_eq!(file, signed);
    assert_eq!(authenticode_sha256(&signed), authenticode_sha256(&own));
}

#[test]
fn an_interrupted_or_earlier_signature_is_written_over() {
    let own = unsigned_image();
    let signed = sign(&own).unwrap();
    let entry = enrol::in_place(&own, &signed).unwrap().directory_at;
    for torn in [own.len() + 8, signed.len() - 1] {
        let mut file = signed[..torn].to_vec();
        file[torn - 4..].fill(0xee);
        file[entry..entry + 8].fill(0);
        let plan = enrol::in_place(&file, &signed).unwrap();
        assert_eq!((plan.tail_at, plan.tail), (own.len(), &signed[own.len()..]));
    }
    let other = SecureBootKey::new([0xcd; RSA_SIZE])
        .signed_image(&own, &[1; RSA_SIZE], &[2; RSA_SIZE])
        .unwrap();
    assert!(enrol::in_place(&other, &signed).is_some());
    assert!(enrol::in_place(&signed, &signed).is_some());
}

#[test]
fn a_staged_copy_that_changes_the_loader_is_refused() {
    let own = unsigned_image();
    let signed = sign(&own).unwrap();
    let entry = enrol::in_place(&own, &signed).unwrap().directory_at;
    let mut changed = own.clone();
    changed[0x200] ^= 1;
    assert_eq!(enrol::in_place(&changed, &signed), None);
    assert_eq!(enrol::in_place(&own, &own), None);
    assert_eq!(enrol::in_place(&own[..own.len() - 8], &signed), None);

    let mut overlapping = own.clone();
    let size = u32::try_from(own.len() + 64).unwrap();
    overlapping[entry..entry + 8].copy_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]);
    overlapping[entry + 4..entry + 8].copy_from_slice(&size.to_le_bytes());
    overlapping.extend_from_slice(&[0xff; 64]);
    assert_eq!(enrol::in_place(&own, &overlapping), None);

    let mut not_a_table = signed.clone();
    not_a_table[own.len() + 6] ^= 1;
    assert_eq!(enrol::in_place(&own, &not_a_table), None);
    let mut short = signed.clone();
    short.pop();
    assert_eq!(enrol::in_place(&own, &short), None);

    let mut many_sections = signed.clone();
    let coff = u32::from_le_bytes(signed[0x3c..0x40].try_into().unwrap()) as usize + 4;
    many_sections[coff + 2..coff + 4].copy_from_slice(&u16::MAX.to_le_bytes());
    assert_eq!(enrol::in_place(&own, &many_sections), None);
}

#[test]
fn the_written_value_follows_the_time_and_certificate() {
    let update = Update {
        variable: Variable::PlatformKey,
        time: time(),
        value: std::vec![1, 2, 3],
    };
    let write = key()
        .authenticated_update(&update, &[0x5a; RSA_SIZE], &[0xa5; RSA_SIZE])
        .unwrap();
    assert_eq!(enrol::written_value(&write), Some(&[1, 2, 3][..]));
    assert_eq!(enrol::written_time(&write), Some(time()));
    assert_eq!(enrol::written_time(&write[..15]), None);
    let mut zoned = write.clone();
    zoned[12] = 1;
    assert_eq!(enrol::written_time(&zoned), None);
    assert_eq!(enrol::written_value(&write[..17]), None);
}

#[test]
fn a_keys_certificate_gives_the_key_back() {
    let certificate = key().certificate(&[0x5a; RSA_SIZE]);
    assert_eq!(der::rsa_modulus(&certificate), Some([0xab; RSA_SIZE]));
    let certified = SecureBootKey::from_certificate(&certificate).unwrap();
    assert_eq!(certified.modulus(), &[0xab; RSA_SIZE]);
    let mut changed = certificate.clone();
    *changed.last_mut().unwrap() ^= 1;
    assert!(SecureBootKey::from_certificate(&changed).is_some());
    let at = certificate.len() / 2;
    changed[at] ^= 1;
    assert!(SecureBootKey::from_certificate(&changed).is_none());
    for len in (0..certificate.len()).step_by(MIRI_STRIDE) {
        assert!(SecureBootKey::from_certificate(&certificate[..len]).is_none());
    }
    assert!(SecureBootKey::from_certificate(&[0x30, 0x84, 0, 0, 0, 1, 0]).is_none());
}

#[test]
fn a_listed_certificate_is_the_one_list_that_holds_it_alone() {
    let certificate = key().certificate(&[0x5a; RSA_SIZE]);
    let list = certificate_list(&certificate).unwrap();
    assert_eq!(
        crate::variable::listed_certificate(&list),
        Some(&certificate[..])
    );
    let two = [&list[..], &list].concat();
    assert_eq!(crate::variable::listed_certificate(&two), None);
    assert_eq!(crate::variable::listed_certificate(&list[1..]), None);
    let hashes = hash_list(&[[1; 32]]).unwrap();
    assert_eq!(crate::variable::listed_certificate(&hashes), None);
    assert_eq!(crate::variable::listed_certificate(&[]), None);
}

const VARIABLE_CONFIG: u32 = 0x8000_0001;
const SEPARATOR: u32 = 0x0000_0004;
const NO_ACTION: u32 = 0x0000_0003;
const EFI_ACTION: u32 = 0x0000_0007;
const VARIABLE_AUTHORITY: u32 = 0x8000_00e0;
const GLOBAL_VARIABLE: &str = "61dfe48bca93d211aa0d00e098032b8c";

/// A `UEFI_VARIABLE_DATA` of the variable `name` under `vendor`.
fn variable_data(vendor: &[u8], name: &str, value: &[u8]) -> Vec<u8> {
    let name: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let mut data = vendor.to_vec();
    data.extend_from_slice(&u64::try_from(name.len() / 2).unwrap().to_le_bytes());
    data.extend_from_slice(&u64::try_from(value.len()).unwrap().to_le_bytes());
    data.extend_from_slice(&name);
    data.extend_from_slice(value);
    data
}

fn global(name: &str, value: &[u8]) -> Vec<u8> {
    variable_data(&hex(GLOBAL_VARIABLE), name, value)
}

/// A PCR 7 entry, as a type, its data and the SHA-256 digest it extends.
type Entry = (u32, Vec<u8>, [u8; 32]);

/// An entry whose digest covers its data, as firmware measures a variable.
fn measured(kind: u32, data: Vec<u8>) -> Entry {
    let digest = sha256(&data);
    (kind, data, digest)
}

/// A crypto-agile event log of `entries` in PCR 7, with a SHA-1 digest
/// beside each SHA-256 one, and the SHA-256 PCR 7 they extend to.
fn pcr7_log(entries: &[Entry]) -> (Vec<u8>, [u8; 32]) {
    let mut log = event_log(&[]);
    let mut pcr7 = [0; 32];
    for (kind, data, digest) in entries {
        log.extend_from_slice(&7u32.to_le_bytes());
        log.extend_from_slice(&kind.to_le_bytes());
        log.extend_from_slice(&2u32.to_le_bytes());
        log.extend_from_slice(&SHA1.to_le_bytes());
        log.extend_from_slice(&[0x11; 20]);
        log.extend_from_slice(&SHA256.to_le_bytes());
        log.extend_from_slice(digest);
        log.extend_from_slice(&u32::try_from(data.len()).unwrap().to_le_bytes());
        log.extend_from_slice(data);
        if *kind != NO_ACTION {
            pcr7 = sha256(&[pcr7, *digest].concat());
        }
    }
    (log, pcr7)
}

/// What firmware measures into PCR 7 with Secure Boot `on` and `pk` as
/// both `PK` and `KEK`, and the staged `db`.
fn secure_boot_entries(on: u8, pk: &[u8]) -> Vec<Entry> {
    keys_entries(on, pk, pk, &staged_db())
}

/// What firmware measures into PCR 7 with Secure Boot `on` under `pk`,
/// `kek` and `db`, then the separator, then where the loader's certificate
/// came from.
fn keys_entries(on: u8, pk: &[u8], kek: &[u8], db: &[u8]) -> Vec<Entry> {
    std::vec![
        measured(VARIABLE_CONFIG, global("SecureBoot", &[on])),
        measured(VARIABLE_CONFIG, global("PK", pk)),
        measured(VARIABLE_CONFIG, global("KEK", kek)),
        measured(VARIABLE_CONFIG, database(db)),
        measured(NO_ACTION, b"no action".to_vec()),
        measured(SEPARATOR, std::vec![0; 4]),
        measured(VARIABLE_AUTHORITY, database(b"owner and certificate")),
    ]
}

/// A `UEFI_VARIABLE_DATA` of `db`.
fn database(value: &[u8]) -> Vec<u8> {
    let (name, vendor) = Variable::Database.name_and_vendor();
    variable_data(&vendor, name, value)
}

fn enrolled_pk() -> Vec<u8> {
    certificate_list(&key().certificate(&[0x5a; RSA_SIZE])).unwrap()
}

/// The `db` enrolment staged: our certificate and an option ROM's hash.
fn staged_db() -> Vec<u8> {
    [enrolled_pk(), hash_list(&[[7; 32]]).unwrap()].concat()
}

/// The enrolled key `log` shows against `pcr7` and what was staged.
fn enrolled_key(log: &[u8], pcr7: &[u8]) -> Result<SecureBootKey, NotEnrolled> {
    let (database, exchange_key) = (staged_db(), enrolled_pk());
    let staged = measured::StagedKeys {
        database: &database,
        exchange_key: &exchange_key,
    };
    measured::enrolled_key(log, pcr7, &staged)
}

fn enrolled(entries: &[Entry]) -> Result<[u8; RSA_SIZE], NotEnrolled> {
    let (log, pcr7) = pcr7_log(entries);
    enrolled_key(&log, &pcr7).map(|key| *key.modulus())
}

#[test]
fn secure_boot_on_with_our_keys_gives_the_enrolled_key() {
    let entries = secure_boot_entries(1, &enrolled_pk());
    assert_eq!(enrolled(&entries), Ok([0xab; RSA_SIZE]));
    let (mut log, pcr7) = pcr7_log(&entries);
    let other = event_log(&[(4, APPLICATION, &[(SHA256, 2)])]);
    log.extend_from_slice(&other[34..]);
    assert!(enrolled_key(&log, &pcr7).is_ok());
    let mut action = entries.clone();
    action.insert(0, measured(EFI_ACTION, b"UEFI Debug Mode".to_vec()));
    assert_eq!(enrolled(&action), Ok([0xab; RSA_SIZE]));
}

#[test]
fn secure_boot_off_or_another_pk_gives_no_key() {
    assert_eq!(
        enrolled(&secure_boot_entries(0, &enrolled_pk())),
        Err(NotEnrolled::Unproven)
    );
    assert_eq!(
        enrolled(&secure_boot_entries(2, &enrolled_pk())),
        Err(NotEnrolled::Unproven)
    );
    assert_eq!(
        enrolled(&secure_boot_entries(1, &[])),
        Err(NotEnrolled::OtherKeys)
    );
    let mut other = SecureBootKey::new([0xcd; RSA_SIZE]).certificate(&[0x5a; RSA_SIZE]);
    let another_machine = certificate_list(&other).unwrap();
    assert_eq!(
        enrolled(&secure_boot_entries(1, &another_machine)),
        Err(NotEnrolled::OtherKeys)
    );
    other[20] ^= 1;
    let foreign = certificate_list(&other).unwrap();
    assert_eq!(
        enrolled(&secure_boot_entries(1, &foreign)),
        Err(NotEnrolled::OtherKeys)
    );
    let two = [enrolled_pk(), enrolled_pk()].concat();
    assert_eq!(
        enrolled(&secure_boot_entries(1, &two)),
        Err(NotEnrolled::OtherKeys)
    );
    let mut entries = secure_boot_entries(1, &enrolled_pk());
    entries.remove(0);
    assert_eq!(enrolled(&entries), Err(NotEnrolled::Unproven));
    let mut elsewhere = secure_boot_entries(1, &enrolled_pk());
    elsewhere[0] = measured(VARIABLE_CONFIG, variable_data(&[0; 16], "SecureBoot", &[1]));
    assert_eq!(enrolled(&elsewhere), Err(NotEnrolled::Unproven));
}

/// The audit's first reproducer: someone in setup mode writes their own
/// `db` and `KEK`, then replays our public `PK` write.
#[test]
fn our_pk_under_another_kek_or_db_gives_no_key() {
    let another =
        certificate_list(&SecureBootKey::new([0xcd; RSA_SIZE]).certificate(&[0x5a; RSA_SIZE]))
            .unwrap();
    let ours = enrolled_pk();
    assert_eq!(
        enrolled(&keys_entries(1, &ours, &another, &another)),
        Err(NotEnrolled::OtherKeys)
    );
    assert_eq!(
        enrolled(&keys_entries(1, &ours, &ours, &another)),
        Err(NotEnrolled::OtherKeys)
    );
    assert_eq!(
        enrolled(&keys_entries(1, &ours, &another, &staged_db())),
        Err(NotEnrolled::OtherKeys)
    );
    let more = [staged_db(), another].concat();
    assert_eq!(
        enrolled(&keys_entries(1, &ours, &ours, &more)),
        Err(NotEnrolled::OtherKeys)
    );
    assert_eq!(
        enrolled(&keys_entries(1, &ours, &ours, &ours)),
        Err(NotEnrolled::OtherKeys)
    );
    let mut no_db = secure_boot_entries(1, &ours);
    no_db.remove(3);
    assert_eq!(enrolled(&no_db), Err(NotEnrolled::Unproven));
    let mut no_kek = secure_boot_entries(1, &ours);
    no_kek.remove(2);
    assert_eq!(enrolled(&no_kek), Err(NotEnrolled::Unproven));
}

/// The audit's second reproducer: a program the firmware ran relabels or
/// garbles the genuine entries, which say Secure Boot is off under another
/// key, and extends forged ones that say it is on under ours.
#[test]
fn genuine_entries_cannot_be_hidden_behind_forged_ones() {
    let another =
        certificate_list(&SecureBootKey::new([0xcd; RSA_SIZE]).certificate(&[0x5a; RSA_SIZE]))
            .unwrap();
    let forged = [
        measured(VARIABLE_CONFIG, global("SecureBoot", &[1])),
        measured(VARIABLE_CONFIG, global("PK", &enrolled_pk())),
        measured(VARIABLE_CONFIG, global("KEK", &enrolled_pk())),
        measured(VARIABLE_CONFIG, database(&staged_db())),
    ];
    for genuine in [
        keys_entries(0, &enrolled_pk(), &enrolled_pk(), &staged_db()),
        keys_entries(1, &another, &another, &another),
    ] {
        let mut relabelled = genuine.clone();
        for entry in &mut relabelled[..4] {
            entry.0 = EFI_ACTION;
        }
        let mut garbled = genuine.clone();
        for entry in &mut garbled[..4] {
            entry.1 = b"garbled".to_vec();
        }
        for hidden in [relabelled, garbled] {
            let before = [&forged[..], &hidden].concat();
            assert_eq!(enrolled(&before), Err(NotEnrolled::Unproven));
            let after = [&hidden[..], &forged].concat();
            assert_eq!(enrolled(&after), Err(NotEnrolled::Unproven));
            let mut within = hidden.clone();
            within.splice(4..4, forged.iter().cloned());
            assert_eq!(enrolled(&within), Err(NotEnrolled::Unproven));
        }
    }
}

/// Genuine entries in a layout the log check does not parse, each name
/// length counting a trailing NUL, then forged ones that parse.
#[test]
fn an_unparsed_variable_before_the_separator_is_refused() {
    let (db, db_vendor) = Variable::Database.name_and_vendor();
    let genuine = [
        global("SecureBoot\0", &[0]),
        global("PK\0", &enrolled_pk()),
        global("KEK\0", &enrolled_pk()),
        variable_data(&db_vendor, &std::format!("{db}\0"), &staged_db()),
    ];
    let mut forged = secure_boot_entries(1, &enrolled_pk());
    for kind in [VARIABLE_CONFIG, EFI_ACTION] {
        let mut entries: Vec<Entry> = genuine
            .iter()
            .map(|data| measured(kind, data.clone()))
            .collect();
        entries.extend(forged.iter().cloned());
        assert_eq!(enrolled(&entries), Err(NotEnrolled::Unproven));
    }
    let dbx = variable_data(&db_vendor, "dbx", b"revoked hashes");
    forged.insert(4, measured(VARIABLE_CONFIG, dbx));
    assert_eq!(enrolled(&forged), Ok([0xab; RSA_SIZE]));
}

#[test]
fn the_configuration_must_end_with_the_separator_and_never_follow_it() {
    let ours = secure_boot_entries(1, &enrolled_pk());
    let mut unseparated = ours.clone();
    unseparated.remove(5);
    assert_eq!(enrolled(&unseparated), Err(NotEnrolled::Unproven));
    let mut error = ours.clone();
    error[5] = measured(SEPARATOR, std::vec![1, 0, 0, 0]);
    assert_eq!(enrolled(&error), Err(NotEnrolled::Unproven));
    let mut late = ours.clone();
    let kek = late.remove(2);
    late.push(kek);
    assert_eq!(enrolled(&late), Err(NotEnrolled::Unproven));
    let mut db_late = ours.clone();
    let db = db_late.remove(3);
    db_late.push(db);
    assert_eq!(enrolled(&db_late), Err(NotEnrolled::Unproven));
    let mut early_authority = ours;
    early_authority.insert(4, measured(VARIABLE_AUTHORITY, database(b"certificate")));
    assert_eq!(enrolled(&early_authority), Err(NotEnrolled::Unproven));
}

#[test]
fn a_log_the_tpm_does_not_vouch_for_gives_no_key() {
    let entries = secure_boot_entries(1, &enrolled_pk());
    let (log, pcr7) = pcr7_log(&entries);
    let mut other_pcr7 = pcr7;
    other_pcr7[0] ^= 1;
    assert_eq!(
        enrolled_key(&log, &other_pcr7).map(|_| ()),
        Err(NotEnrolled::Unproven)
    );
    assert_eq!(
        enrolled_key(&log, &pcr7[..31]).map(|_| ()),
        Err(NotEnrolled::Unproven)
    );
    let mut lying = entries.clone();
    lying[0].1 = global("SecureBoot", &[1]);
    lying[0].2 = sha256(&global("SecureBoot", &[0]));
    assert_eq!(enrolled(&lying), Err(NotEnrolled::Unproven));
    let mut twice = entries.clone();
    twice.push(measured(VARIABLE_CONFIG, global("SecureBoot", &[1])));
    assert_eq!(enrolled(&twice), Err(NotEnrolled::Unproven));
    let mut twice_before = entries.clone();
    twice_before.insert(1, measured(VARIABLE_CONFIG, global("SecureBoot", &[1])));
    assert_eq!(enrolled(&twice_before), Err(NotEnrolled::Unproven));
    let mut unmeasured_action = entries.clone();
    unmeasured_action[4] = (EFI_ACTION, b"action".to_vec(), [3; 32]);
    assert_eq!(enrolled(&unmeasured_action), Err(NotEnrolled::Unproven));
    let (shown, _) = pcr7_log(&entries[..2]);
    assert_eq!(
        enrolled_key(&shown, &pcr7).map(|_| ()),
        Err(NotEnrolled::Unproven)
    );
    let sha1_only = event_log(&[(7, VARIABLE_CONFIG, &[(SHA1, 1)])]);
    let (_, empty) = pcr7_log(&[]);
    assert_eq!(
        enrolled_key(&sha1_only, &empty).map(|_| ()),
        Err(NotEnrolled::Unproven)
    );
    assert_eq!(
        enrolled_key(&log[..log.len() - 1], &pcr7).map(|_| ()),
        Err(NotEnrolled::Unproven)
    );
    assert_eq!(
        enrolled_key(&[], &empty).map(|_| ()),
        Err(NotEnrolled::Unproven)
    );
}

#[test]
fn a_damaged_secure_boot_log_never_panics() {
    let (log, pcr7) = pcr7_log(&secure_boot_entries(1, &enrolled_pk()));
    for len in (0..log.len()).step_by(MIRI_STRIDE) {
        assert_eq!(
            enrolled_key(&log[..len], &pcr7).map(|_| ()),
            Err(NotEnrolled::Unproven)
        );
    }
    for at in (0..log.len()).step_by(7 * MIRI_STRIDE) {
        for byte in [0, 1, 0x7f, 0xff] {
            let mut damaged = log.clone();
            damaged[at] = byte;
            let _ = enrolled_key(&damaged, &pcr7).ok();
        }
    }
}

fn extend(value: [u8; 32], digest: [u8; 32]) -> [u8; 32] {
    sha256(&[value, digest].concat())
}

#[test]
fn replaying_extends_each_sha256_digest_into_its_pcr_in_turn() {
    let locality = [&b"StartupLocality\0"[..], &[3]].concat();
    let log = event_log_with(&[
        ((0, NO_ACTION, &[(SHA256, 0)]), &locality),
        ((0, 8, &[(SHA1, 1), (SHA256, 0xa0)]), b"crtm"),
        ((4, APPLICATION, &[(SHA256, 0xa4)]), b"app"),
        ((4, APPLICATION, &[(SHA256, 0xb4)]), b"app"),
        ((14, 13, &[(SHA256, 0xae)]), b"loader"),
    ]);
    let replayed = replay::replay(&log).unwrap();

    let mut started = [0; 32];
    started[31] = 3;
    assert_eq!(replayed.events, 4);
    assert_eq!(replayed.pcrs[0], extend(started, [0xa0; 32]));
    assert_eq!(
        replayed.pcrs[4],
        extend(extend([0; 32], [0xa4; 32]), [0xb4; 32])
    );
    assert_eq!(replayed.pcrs[7], [0; 32]);
}

#[test]
fn a_boot_pcr_entry_without_sha256_or_a_damaged_log_replays_to_nothing() {
    assert_eq!(
        replay::replay(&event_log(&[(4, APPLICATION, &[(SHA1, 1)])])),
        None
    );
    let mut log = event_log(&[(4, APPLICATION, &[(SHA256, 1)])]);
    log.pop();
    assert_eq!(replay::replay(&log), None);
    let later = replay::replay(&event_log(&[(14, 13, &[(SHA1, 1)])])).unwrap();
    assert_eq!(later.events, 1);
}

#[test]
fn only_pcrs_the_tpm_holds_otherwise_differ_and_pcr_5_allows_exit_boot_services() {
    let replayed = replay::replay(&event_log(&[(5, 7, &[(SHA256, 0xa5)])])).unwrap();
    let mut read = replayed.pcrs;
    assert!(replayed.differing(&read).is_empty());

    read[5] = [
        &b"Exit Boot Services Invocation"[..],
        b"Exit Boot Services Returned with Success",
    ]
    .iter()
    .fold(read[5], |value, action| extend(value, sha256(action)));
    assert!(replayed.differing(&read).is_empty());

    read[2] = [0xff; 32];
    read[5] = [0xff; 32];
    assert_eq!(replayed.differing(&read), [2, 5]);
}

/// Whether `bytes` is a run of elements whose tags and lengths the `der`
/// crate reads as DER, down through every constructed element. Values are
/// checked by the typed reads in the test below; the RSA key inside the
/// certificate's bit string by [`der::rsa_modulus`].
fn der_framed(bytes: &[u8]) -> bool {
    use ::der::asn1::AnyRef;
    use ::der::{Decode, Reader, SliceReader, Tagged};

    let Ok(mut reader) = SliceReader::new(bytes) else {
        return false;
    };
    while !reader.is_finished() {
        let Ok(element) = AnyRef::decode(&mut reader) else {
            return false;
        };
        if element.tag().is_constructed() && !der_framed(element.value()) {
            return false;
        }
    }
    true
}

#[test]
fn what_we_encode_is_der() {
    use ::der::Decode;
    use ::der::asn1::{BitStringRef, Null, UintRef};

    assert!(der_framed(&key().certificate(&[0x5a; RSA_SIZE])));
    let unsigned = unsigned_image();
    let signed = key()
        .signed_image(&unsigned, &[0x5a; RSA_SIZE], &[0xa5; RSA_SIZE])
        .unwrap();
    let signature = &signed[unsigned.len() + 8..];
    let padding = signature
        .iter()
        .rev()
        .take_while(|&&byte| byte == 0)
        .count();
    assert!(der_framed(&signature[..signature.len() - padding]));
    for value in [&[0, 0, 0x80][..], &[0, 1], &[0x7f], &[]] {
        let encoded = der::unsigned(value);
        assert!(UintRef::from_der(&encoded).is_ok(), "{value:02x?}");
    }
    assert!(bool::from_der(&der::boolean(true)).unwrap());
    assert!(!bool::from_der(&der::boolean(false)).unwrap());
    assert!(Null::from_der(&der::null()).is_ok());
    assert!(BitStringRef::from_der(&der::flags(2, &[0x84])).is_ok());
    assert_eq!(
        der::set_of(&[&der::small(2), &der::small(1)]),
        [0x31, 6, 2, 1, 1, 2, 1, 2]
    );
    assert!(!der_framed(&[0x04, 0x81, 0x01, 0x00]));
}

#[test]
fn a_modulus_below_2048_bits_is_refused() {
    let mut modulus = [0xab; RSA_SIZE];
    modulus[0] = 0x7f;
    let certificate = SecureBootKey::new(modulus).certificate(&[0x5a; RSA_SIZE]);
    assert!(der::rsa_modulus(&key().certificate(&[0x5a; RSA_SIZE])).is_some());
    assert_eq!(der::rsa_modulus(&certificate), None);
}

/// `own` cut at `at` and followed by a well-formed certificate table of
/// `payload` bytes, which its directory entry names.
#[expect(clippy::arithmetic_side_effects, reason = "a fixed test image")]
fn with_table_at(own: &[u8], at: usize, payload: usize) -> Vec<u8> {
    let size = u32::try_from(8 + payload).unwrap();
    let mut signed = own[..at].to_vec();
    signed.extend_from_slice(&size.to_le_bytes());
    signed.extend_from_slice(&[0x00, 0x02, 0x02, 0x00]);
    signed.extend(std::iter::repeat_n(0x77, payload));
    put(&mut signed, OPTIONAL + 144, u32::try_from(at).unwrap());
    put(&mut signed, OPTIONAL + 148, size);
    signed
}

/// The last section of the test image ends at 0x260.
#[test]
fn a_signed_copy_whose_table_starts_inside_a_section_is_refused() {
    let own = unsigned_image();
    assert!(enrol::in_place(&own, &with_table_at(&own, 0x260, 0x20)).is_some());
    assert!(enrol::in_place(&own, &with_table_at(&own, 0x25f, 0x20)).is_none());
}

#[test]
fn headers_shorter_than_the_certificate_entry_are_refused() {
    let mut own = unsigned_image();
    put(&mut own, OPTIONAL + 60, 0);
    let signed = with_table_at(&own, own.len(), 0x20);
    assert!(enrol::in_place(&own, &signed).is_none());
}

#[test]
fn the_fewest_directories_and_the_shortest_optional_header_are_read() {
    let image = image();
    let mut five = image.clone();
    put(&mut five, OPTIONAL + 108, 5);
    assert!(authenticode_sha256(&five).is_some());
    let table = OPTIONAL + 240;
    let shortest = OPTIONAL + 152;
    let mut short = image;
    short.copy_within(table..table + 80, shortest);
    short[0x54..0x56].copy_from_slice(&152u16.to_le_bytes());
    assert!(authenticode_sha256(&short).is_some());
    short[0x54..0x56].copy_from_slice(&151u16.to_le_bytes());
    assert_eq!(authenticode_sha256(&short), None);
}

#[test]
fn headers_past_the_image_are_refused() {
    let image = image();
    let mut long_headers = image.clone();
    put(
        &mut long_headers,
        OPTIONAL + 60,
        u32::try_from(image.len() + 1).unwrap(),
    );
    assert_eq!(authenticode_sha256(&long_headers), None);
}

#[test]
fn every_month_has_its_last_day() {
    let lasts = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    for (month, last) in (1..=12).zip(lasts) {
        assert!(Time::new(2026, month, last, 0, 0, 0).is_some(), "{month}");
        assert_eq!(Time::new(2026, month, last + 1, 0, 0, 0), None, "{month}");
    }
}

/// A `UEFI_IMAGE_LOAD_EVENT` whose device path is `path` as given.
fn image_load_path(path: &[u8]) -> Vec<u8> {
    let mut data = std::vec![0; 24];
    data.extend_from_slice(&u64::try_from(path.len()).unwrap().to_le_bytes());
    data.extend_from_slice(path);
    data
}

/// The cut node `5 5 2 0` is 2 bytes long; read on from 2 bytes later,
/// `2 0 4 0` would be a whole node that reaches the end node, so only the
/// check of a node's length refuses the path.
#[test]
fn a_rom_path_with_a_file_or_a_cut_node_is_no_option_rom() {
    let rom = [&PCI[..], &[6, 0, 0, 0], &ROM_OFFSET, &[6, 0, 0, 0]].concat();
    let end = [0x7f, 0xff, 4, 0];
    let with = |tail: &[u8]| {
        let path = [&rom[..], tail, &end].concat();
        let log = event_log_with(&[((2, DRIVER, &[(SHA256, 2)]), &image_load_path(&path))]);
        measured::option_roms(&log)
    };
    assert_eq!(with(&[]), [[2; 32]]);
    assert_eq!(with(&[5, 5, 4, 0]), [[2; 32]]);
    assert!(with(&[4, 4, 6, 0, 0, 0]).is_empty());
    assert!(with(&[5, 5, 2, 0, 4, 0]).is_empty());
}

const CRTM_VERSION: u32 = 0x0000_0008;

#[test]
fn the_startup_locality_counts_only_for_pcr_0() {
    let locality = [&b"StartupLocality\0"[..], &[3]].concat();
    let log = event_log_with(&[
        ((3, NO_ACTION, &[(SHA256, 0)]), &locality),
        ((3, CRTM_VERSION, &[(SHA256, 0xa3)]), b"crtm"),
    ]);
    let replayed = replay::replay(&log).unwrap();
    assert_eq!(replayed.pcrs[3], extend([0; 32], [0xa3; 32]));
}

#[test]
fn of_two_headers_of_one_generation_the_first_copy_wins() {
    use staging::Kind;
    let loader: [(Kind, &[u8]); 1] = [(Kind::SignedLoader, b"loader")];
    let first = staging::stage(None, STAGING_LEN, &loader, STAGING_KEY).unwrap();
    let mut disk = Disk::new();
    disk.apply(&first, &[b"loader"], true);
    let second = staging::stage(disk.newest().as_ref(), STAGING_LEN, &loader, STAGING_KEY);
    let same = forge(&second.unwrap().header, |body| body[14..18].fill(0));
    disk.write(staging::COPY_OFFSETS[1], &same);
    let newest = disk.newest().unwrap();
    assert_eq!((newest.copy, newest.generation), (0, 0));
}

fn holds(bytes: &[u8], part: &[u8]) -> bool {
    bytes.windows(part.len()).any(|window| window == part)
}

#[test]
fn a_signature_names_its_certificate_its_signer_and_the_image_hash() {
    let unsigned = unsigned_image();
    let certificate_signature = [0x5a; RSA_SIZE];
    let signed = key()
        .signed_image(&unsigned, &certificate_signature, &[0xa5; RSA_SIZE])
        .unwrap();
    let signature = &signed[unsigned.len() + 8..];
    assert!(holds(signature, &key().certificate(&certificate_signature)));
    assert!(holds(signature, &key().issuer_and_serial()));
    assert!(holds(signature, &authenticode_sha256(&unsigned).unwrap()));
}
