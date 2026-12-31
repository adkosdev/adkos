extern crate std;

use std::vec;
use std::vec::Vec;

use adkos_sign::{PUBLIC_KEY, ROOT_PUBLIC_KEY, ROOT_SEED, ROOT_SIGNATURE, SEED, SIGNATURE};
use adkos_wire::{Bytes, Ref};

use super::*;

/// Declares a root record of bytes for each kind of document.
macro_rules! roots {
    ($($kind:ident)*) => {$(
        struct $kind;

        impl Record for $kind {
            type Value<'a> = Bytes<'a, MAX_ROOT>;
            const DOMAIN: &'static [u8] =
                concat!("adkos-record-1\0demo-1\0", stringify!($kind), "\0").as_bytes();
            const LEVELS: core::ops::RangeInclusive<u32> = 1..=0x0403_0201;
        }

        impl Root for $kind {
            const KIND: Kind = Kind::$kind;
        }
    )*};
}

roots!(Package Profile IndexRoot IndexTargets IndexSnapshot IndexTimestamp Lineage Advisory Script);

/// Another struct that starts packages, as a second format of them would.
struct NextPackage;

impl Record for NextPackage {
    type Value<'a> = Bytes<'a, MAX_ROOT>;
    const DOMAIN: &'static [u8] = b"adkos-record-1\0demo-2\0Package\0";
    const LEVELS: core::ops::RangeInclusive<u32> = Package::LEVELS;
}

impl Root for NextPackage {
    const KIND: Kind = Kind::Package;
}

/// A root record: the length of its bytes and the bytes.
const ROOT: &[u8] = b"\x0d\0\0\0a root record";
const LEVEL: u32 = 0x0102;

fn document<T: Root>() -> Document<'static, T> {
    Document::new(LEVEL, ROOT).unwrap()
}

fn count<T: Root>(envelope: &Envelope<'_, T>, keys: &[PublicKey<'_>]) -> usize {
    envelope.signed_by(&Signers::new(keys).unwrap())
}

fn hybrid_record(seed: u8) -> Vec<u8> {
    let mut record = (Suite::Hybrid as u16).to_le_bytes().to_vec();
    record.extend_from_slice(&adkos_sign::public_key(&[seed; SEED]));
    record
}

fn hybrid_signature<T: Root>(seed: u8, document: Document<'_, T>) -> [u8; SIGNATURE] {
    let record = hybrid_record(seed);
    let id = PublicKey::read(&record).unwrap().id();
    let mut buffer = [0; MAX_MESSAGE];
    let message = document.message(&id, &mut buffer).unwrap();
    adkos_sign::sign(&[seed; SEED], message).unwrap()
}

fn sealed_with<T: Root>(document: Document<'_, T>, signatures: &mut [Signature<'_>]) -> Vec<u8> {
    let mut out = vec![0; MAX_ENVELOPE];
    let len = document.seal(signatures, &mut out).unwrap();
    out.truncate(len);
    out
}

/// The envelope of `document` signed by the hybrid keys of `seeds`.
fn sealed<T: Root>(document: Document<'_, T>, seeds: &[u8]) -> Vec<u8> {
    let signed: Vec<_> = seeds
        .iter()
        .map(|seed| {
            let id = PublicKey::read(&hybrid_record(*seed)).unwrap().id();
            (id, hybrid_signature(*seed, document))
        })
        .collect();
    let mut signatures: Vec<_> = signed
        .iter()
        .map(|(key_id, bytes)| hybrid(key_id, bytes))
        .collect();
    sealed_with(document, &mut signatures)
}

const fn hybrid<'a>(key_id: &'a [u8; KEY_ID], bytes: &'a [u8]) -> Signature<'a> {
    Signature {
        suite: Suite::Hybrid as u16,
        key_id,
        bytes,
    }
}

/// Why `bytes` are no envelope of a `T`.
fn refused<T: Root>(bytes: &[u8]) -> Option<Error> {
    open::<T>(bytes).err()
}

/// Offsets in an envelope over [`ROOT`].
const KIND_AT: usize = MAGIC.len();
const LEVEL_AT: usize = KIND_AT + 2;
const LENGTH_AT: usize = LEVEL_AT + 4;
const COUNT_AT: usize = LENGTH_AT + 4 + ROOT.len();
const FIRST_SIGNATURE: usize = COUNT_AT + 1;

/// These digests were computed apart from this code.
const HYBRID_ID: [u8; 64] = [
    0xb9, 0x1b, 0x04, 0xc0, 0x70, 0x3b, 0xd7, 0xd4, 0xaa, 0xf5, 0xdb, 0xa2, 0x7e, 0x15, 0xdd, 0xd4,
    0xfd, 0xe9, 0x30, 0x1c, 0xac, 0xb8, 0x1f, 0xcc, 0x19, 0x53, 0x82, 0x6c, 0xf6, 0xe7, 0x0a, 0x6d,
    0xf0, 0x20, 0xe0, 0x1b, 0x65, 0x7f, 0xdb, 0xc1, 0xdf, 0xc7, 0x78, 0xbb, 0xe8, 0x20, 0xf1, 0x55,
    0x75, 0x3f, 0x96, 0x19, 0xa2, 0x5f, 0xa3, 0x71, 0xfc, 0x64, 0x6f, 0x08, 0x63, 0x0a, 0xaa, 0x07,
];
const ROOT_ID: [u8; 64] = [
    0x72, 0xa6, 0x98, 0x64, 0xe6, 0xc1, 0x96, 0x0d, 0x50, 0xc1, 0xf7, 0xaa, 0x3e, 0x23, 0x4c, 0xd4,
    0x24, 0xd4, 0x79, 0x3e, 0x72, 0xce, 0x80, 0xe2, 0x9d, 0xff, 0x2a, 0xd6, 0x0f, 0x51, 0x6e, 0xe4,
    0x4b, 0xf9, 0xac, 0x70, 0xd5, 0x37, 0x55, 0x66, 0x66, 0x3e, 0x2e, 0x38, 0x1a, 0xbe, 0x01, 0x5e,
    0x73, 0x35, 0xc2, 0x10, 0x51, 0xf3, 0x00, 0x5f, 0x71, 0x36, 0xc6, 0xd2, 0x80, 0x12, 0xfd, 0x0f,
];
const PACKAGE_IDENTITY: [u8; 64] = [
    0x11, 0xdb, 0x62, 0x88, 0x98, 0xdd, 0x93, 0x4f, 0xca, 0x27, 0x69, 0xbc, 0xe8, 0x4c, 0xc3, 0xb2,
    0xc1, 0xec, 0xb6, 0x98, 0x23, 0xa6, 0x39, 0x3f, 0x82, 0x83, 0x61, 0x84, 0x2d, 0xbf, 0xa3, 0x3a,
    0xe9, 0xe3, 0xf2, 0xce, 0x6a, 0x51, 0xc2, 0xa7, 0xaa, 0x43, 0x16, 0x83, 0x09, 0x08, 0x76, 0x23,
    0x86, 0x14, 0xf8, 0x71, 0x2e, 0xc8, 0xed, 0x6d, 0xaf, 0x9a, 0x01, 0xbc, 0xc2, 0x6a, 0xdf, 0x73,
];

/// Checks the bytes signed and sealed for a `T` against its documented number
/// and domain.
fn assert_format<T: Root>(number: u8, domain: &[u8]) {
    let root = b"\x03\0\0\0abc";
    let document = Document::<T>::new(0x0403_0201, root).unwrap();
    let mut buffer = [0; MAX_MESSAGE];
    let message = document.message(&[5; 64], &mut buffer).unwrap();
    assert_eq!(message, [domain, &[5; 64], &document.identity()].concat());
    let mut one = [Signature {
        suite: 0x0807,
        key_id: &[5; 64],
        bytes: &[9, 10],
    }];
    let head = [
        b"adkos-signed-1\0",
        &[number, 0, 1, 2, 3, 4, 7, 0, 0, 0][..],
    ]
    .concat();
    let tail = [&[7, 8][..], &[5; 64], &[2, 0, 0, 0, 9, 10]].concat();
    let expected = [&head[..], root, &[1], &tail].concat();
    assert_eq!(sealed_with(document, &mut one), expected);
}

#[test]
fn every_byte_of_the_format_is_the_documented_one() {
    assert_format::<Package>(1, b"adkos-package-1\0");
    assert_format::<Profile>(2, b"adkos-profile-1\0");
    assert_format::<IndexRoot>(4, b"adkos-index-root-1\0");
    assert_format::<IndexTargets>(5, b"adkos-index-targets-1\0");
    assert_format::<IndexSnapshot>(6, b"adkos-index-snapshot-1\0");
    assert_format::<IndexTimestamp>(7, b"adkos-index-timestamp-1\0");
    assert_format::<Lineage>(8, b"adkos-lineage-1\0");
    assert_format::<Advisory>(9, b"adkos-advisory-1\0");
    assert_format::<Script>(10, b"adkos-script-1\0");
}

#[test]
fn kind_three_is_never_used_again() {
    let mut envelope = sealed(document::<Package>(), &[1]);
    envelope[KIND_AT..LEVEL_AT].copy_from_slice(&3u16.to_le_bytes());
    assert_eq!(refused::<Package>(&envelope), Some(Error::UnknownKind));
}

#[test]
fn a_message_holds_the_longest_domain_and_no_more() {
    let longest = Kind::ALL.iter().map(|kind| kind.domain().len()).max();
    assert_eq!(longest, Some(MAX_DOMAIN));
    assert_eq!(MAX_MESSAGE, MAX_DOMAIN + 64 + 64);
}

#[test]
fn a_document_is_named_by_the_digest_of_its_root_record() {
    let (level, root) = (0x0403_0201, b"\x03\0\0\0abc");
    let document = Document::<Package>::new(level, root).unwrap();
    assert_eq!(document.identity(), PACKAGE_IDENTITY);
    let named = Ref::<Package>::of(level, root, sha512).unwrap();
    assert_eq!(named.digest(), &PACKAGE_IDENTITY);
    assert_eq!(named.read(level, root, sha512), Ok(Bytes(b"abc")));
}

#[test]
fn a_document_is_only_made_of_a_root_record_its_reader_knows() {
    let error = |level, root| Document::<Script>::new(level, root).err();
    assert_eq!(error(LEVEL, ROOT), None);
    assert_eq!(document::<Script>().read(), Ok(Bytes(b"a root record")));
    assert_eq!(document::<Script>().level(), LEVEL);
    let short = Error::Root(adkos_wire::Error::Short);
    assert_eq!(error(LEVEL, &ROOT[..ROOT.len() - 1]), Some(short));
    let unknown = Error::Root(adkos_wire::Error::Level);
    assert_eq!(error(0, ROOT), Some(unknown));
    assert_eq!(error(u32::MAX, ROOT), Some(unknown));
}

#[test]
fn a_threshold_counts_each_key_once_and_only_keys_that_signed() {
    let envelope = sealed(document::<IndexRoot>(), &[1, 2]);
    let opened = open::<IndexRoot>(&envelope).unwrap();
    assert_eq!(opened.unverified().root, ROOT);
    let records = [hybrid_record(1), hybrid_record(2), hybrid_record(3)];
    let keys = [&records[0], &records[1], &records[2]].map(|key| PublicKey::read(key).unwrap());
    let [one, two, three] = keys;
    assert_eq!(count(&opened, &[one, two]), 2);
    assert_eq!(count(&opened, &[three, two]), 1);
    assert_eq!(count(&opened, &[three]), 0);
    assert_eq!(count(&opened, &[]), 0);
    assert_eq!(Signers::new(&[one, one]).err(), Some(Error::SharedKey));
    let signed = |keys, threshold| {
        let threshold = NonZeroUsize::new(threshold).unwrap();
        let document = opened.signed(&Signers::new(keys).unwrap(), threshold)?;
        document.read()
    };
    assert_eq!(signed(&keys, 2), Ok(Bytes(b"a root record")));
    assert_eq!(signed(&keys, 3), Err(Error::Unsigned));
    assert_eq!(signed(&keys[2..], 1), Err(Error::Unsigned));
    assert_eq!(signed(&[], 1), Err(Error::Unsigned));
}

#[test]
fn a_signed_document_its_reader_does_not_know_is_not_handed_over() {
    let record = hybrid_record(1);
    let signers = [PublicKey::read(&record).unwrap()];
    let signers = Signers::new(&signers).unwrap();
    let signed = |level, root| {
        let envelope = sealed(Document::<Package>::unchecked(level, root), &[1]);
        let opened = open::<Package>(&envelope).unwrap();
        assert_eq!(opened.signed_by(&signers), 1);
        opened.signed(&signers, NonZeroUsize::MIN).err()
    };
    assert_eq!(signed(LEVEL, ROOT), None);
    let unknown = Error::Root(adkos_wire::Error::Level);
    assert_eq!(signed(u32::MAX, ROOT), Some(unknown));
    let short = Error::Root(adkos_wire::Error::Short);
    assert_eq!(signed(LEVEL, &ROOT[..ROOT.len() - 1]), Some(short));
}

#[test]
fn a_signature_never_counts_for_another_kind_struct_or_level() {
    let envelope = sealed(document::<Package>(), &[1]);
    let record = hybrid_record(1);
    let key = [PublicKey::read(&record).unwrap()];
    let whole = open::<Package>(&envelope).unwrap();
    assert_eq!(count(&whole, &key), 1);
    assert_eq!(refused::<Profile>(&envelope), Some(Error::WrongKind));
    let mut moved = envelope.clone();
    moved[KIND_AT..LEVEL_AT].copy_from_slice(&(Kind::Profile as u16).to_le_bytes());
    assert_eq!(count(&open::<Profile>(&moved).unwrap(), &key), 0);
    assert_eq!(count(&open::<NextPackage>(&envelope).unwrap(), &key), 0);
    for level in [0, LEVEL - 1, LEVEL + 1, u32::MAX] {
        let mut moved = envelope.clone();
        moved[LEVEL_AT..LENGTH_AT].copy_from_slice(&level.to_le_bytes());
        let moved = open::<Package>(&moved).unwrap();
        assert_eq!(
            (moved.unverified().level(), count(&moved, &key)),
            (level, 0)
        );
    }
}

/// Two signers' public signatures must not make one of a third key that
/// nobody holds: one with a part of each.
#[test]
fn a_signature_never_counts_for_another_key_of_the_same_parts() {
    let (one, two) = (hybrid_record(1), hybrid_record(2));
    let mixed = [&one[..34], &two[34..]].concat();
    let mixed = PublicKey::read(&mixed).unwrap();
    let mut bytes = hybrid_signature(2, document::<Package>());
    bytes[..64].copy_from_slice(&hybrid_signature(1, document::<Package>())[..64]);
    let envelope = sealed_with(document::<Package>(), &mut [hybrid(&mixed.id(), &bytes)]);
    assert_eq!(count(&open::<Package>(&envelope).unwrap(), &[mixed]), 0);
}

#[test]
fn a_signature_of_an_unknown_suite_is_skipped_and_never_counts() {
    let record = hybrid_record(1);
    let key = PublicKey::read(&record).unwrap();
    let id = key.id();
    let bytes = hybrid_signature(1, document::<Package>());
    let mut signature = hybrid(&id, &bytes);
    signature.suite = 99;
    let envelope = sealed_with(document::<Package>(), &mut [signature]);
    let opened = open::<Package>(&envelope).unwrap();
    assert_eq!(opened.signatures().collect::<Vec<_>>(), [signature]);
    assert_eq!(count(&opened, &[key]), 0);
}

#[test]
fn a_root_key_counts_only_with_a_signature_of_its_own_suite() {
    let seed = [5; ROOT_SEED];
    let mut record = (Suite::Root as u16).to_le_bytes().to_vec();
    record.extend_from_slice(&adkos_sign::root_public_key(&seed));
    let key = PublicKey::read(&record).unwrap();
    let id = key.id();
    let mut buffer = [0; MAX_MESSAGE];
    let message = document::<IndexRoot>().message(&id, &mut buffer).unwrap();
    let mut full = vec![0; ROOT_SIGNATURE];
    adkos_sign::root_sign(&seed, message, (&mut full[..]).try_into().unwrap()).unwrap();
    let counted = |suite: Suite, bytes: &[u8]| {
        let mut signature = hybrid(&id, bytes);
        signature.suite = suite as u16;
        let envelope = sealed_with(document::<IndexRoot>(), &mut [signature]);
        count(&open::<IndexRoot>(&envelope).unwrap(), &[key])
    };
    assert_eq!(counted(Suite::Root, &full), 1);
    assert_eq!(counted(Suite::Hybrid, &full[..SIGNATURE]), 0);
}

#[test]
fn the_layout_is_refused_whole_when_anything_is_off() {
    let envelope = sealed(document::<Lineage>(), &[1]);
    let refused = refused::<Lineage>;
    assert_eq!(refused(&envelope), None);
    assert_eq!(refused(&envelope[..envelope.len() - 1]), Some(Error::Short));
    let longer = [envelope.as_slice(), &[0]].concat();
    assert_eq!(refused(&longer), Some(Error::Trailing));
    let mut magic = envelope.clone();
    magic[0] = b'b';
    assert_eq!(refused(&magic), Some(Error::Magic));
    let mut none = envelope;
    none[COUNT_AT] = 0;
    assert_eq!(refused(&none), Some(Error::Count));
}

#[test]
fn signatures_are_sorted_unique_and_of_their_suite_s_length() {
    let envelope = sealed(document::<Advisory>(), &[1, 2]);
    let refused = refused::<Advisory>;
    let entry = 2 + KEY_ID + 4 + SIGNATURE;
    let (first, second) = (FIRST_SIGNATURE, FIRST_SIGNATURE + entry);
    let mut swapped = envelope.clone();
    swapped[first..second].copy_from_slice(&envelope[second..second + entry]);
    swapped[second..second + entry].copy_from_slice(&envelope[first..second]);
    assert_eq!(refused(&swapped), Some(Error::Order));
    let mut repeated = envelope.clone();
    repeated[second..second + entry].copy_from_slice(&envelope[first..second]);
    assert_eq!(refused(&repeated), Some(Error::Order));
    let mut short = envelope[..second].to_vec();
    short[COUNT_AT] = 1;
    let len_at = first + 2 + KEY_ID;
    short[len_at..len_at + 4].copy_from_slice(&u32::try_from(SIGNATURE - 1).unwrap().to_le_bytes());
    short.pop();
    assert_eq!(refused(&short), Some(Error::SignatureLength));
}

#[test]
fn key_records_have_a_known_suite_and_its_length() {
    let record = hybrid_record(1);
    assert_eq!(PublicKey::read(&record).unwrap().suite(), Suite::Hybrid);
    assert_eq!(PublicKey::read(&record[..1]), Err(Error::Short));
    assert_eq!(
        PublicKey::read(&record[..record.len() - 1]),
        Err(Error::KeyLength)
    );
    let longer = [record.as_slice(), &[0]].concat();
    assert_eq!(PublicKey::read(&longer), Err(Error::KeyLength));
    let mut unknown = record.clone();
    unknown[0] = 3;
    assert_eq!(PublicKey::read(&unknown), Err(Error::UnknownSuite));
    let mut root = (Suite::Root as u16).to_le_bytes().to_vec();
    root.extend_from_slice(&[0; ROOT_PUBLIC_KEY]);
    assert_eq!(PublicKey::read(&root).unwrap().suite(), Suite::Root);
    assert_eq!(record.len(), 2 + PUBLIC_KEY);
}

/// A key record whose algorithms' keys are filled with one byte each.
fn filled_record(suite: Suite, fill: [u8; 3]) -> Vec<u8> {
    let [classic, lattice, hashed] = fill;
    let mut record = (suite as u16).to_le_bytes().to_vec();
    record.extend_from_slice(&[classic; 32]);
    record.extend_from_slice(&[lattice; PUBLIC_KEY - 32]);
    if suite == Suite::Root {
        record.extend_from_slice(&[hashed; ROOT_PUBLIC_KEY - PUBLIC_KEY]);
    }
    record
}

#[test]
fn keys_that_share_an_algorithm_s_key_are_one_key() {
    let shares = |one: (Suite, [u8; 3]), other: (Suite, [u8; 3])| {
        let (one, other) = (filled_record(one.0, one.1), filled_record(other.0, other.1));
        let [one, other] = [&one, &other].map(|record| PublicKey::read(record).unwrap());
        assert_eq!(one.shares_part_with(&other), other.shares_part_with(&one));
        one.shares_part_with(&other)
    };
    let (hybrid, root) = (Suite::Hybrid, Suite::Root);
    assert!(!shares((hybrid, [1, 2, 0]), (hybrid, [3, 4, 0])));
    assert!(!shares((root, [1, 2, 3]), (root, [4, 5, 6])));
    assert!(shares((hybrid, [1, 2, 0]), (hybrid, [1, 4, 0])));
    assert!(shares((hybrid, [1, 2, 0]), (hybrid, [3, 2, 0])));
    assert!(shares((root, [1, 2, 3]), (root, [4, 5, 3])));
    assert!(shares((root, [1, 2, 3]), (hybrid, [1, 2, 0])));
}

#[test]
fn a_key_is_named_by_the_sha_512_of_its_domain_and_record() {
    let mut record = vec![7; 2 + PUBLIC_KEY];
    record[..2].copy_from_slice(&[1, 0]);
    let hybrid = PublicKey::read(&record).unwrap();
    assert_eq!((hybrid.suite(), hybrid.id()), (Suite::Hybrid, HYBRID_ID));
    let mut record = vec![7; 2 + ROOT_PUBLIC_KEY];
    record[..2].copy_from_slice(&[2, 0]);
    let root = PublicKey::read(&record).unwrap();
    assert_eq!((root.suite(), root.id()), (Suite::Root, ROOT_ID));
}

#[test]
fn sealing_refuses_what_opening_would() {
    let one = Signature {
        suite: 99,
        key_id: &[0; KEY_ID],
        bytes: &[],
    };
    let mut out = vec![0; MAX_ENVELOPE];
    let mut seal = |signatures: &mut [Signature<'_>], room: usize| {
        document::<Package>().seal(signatures, &mut out[..room])
    };
    assert_eq!(seal(&mut [], MAX_ENVELOPE), Err(Error::Count));
    assert_eq!(seal(&mut [one, one], MAX_ENVELOPE), Err(Error::Order));
    assert_eq!(seal(&mut [one], 10), Err(Error::Full));
    for count in [MAX_SIGNATURES + 1, MAX_SIGNATURES * 10] {
        let mut signatures = vec![one; count];
        assert_eq!(seal(&mut signatures, MAX_ENVELOPE), Err(Error::Count));
    }
}

#[test]
fn envelopes_take_their_limits_and_refuse_ten_times_them() {
    let mut root = vec![7; MAX_ROOT];
    root[..4].copy_from_slice(&u32::try_from(MAX_ROOT - 4).unwrap().to_le_bytes());
    let largest = Document::<Script>::new(LEVEL, &root).unwrap();
    let ids: Vec<_> = (0..16).map(|id| [id; KEY_ID]).collect();
    let bytes = vec![0; ROOT_SIGNATURE];
    let mut signatures: Vec<_> = ids.iter().map(|id| hybrid(id, &bytes)).collect();
    for signature in &mut signatures {
        signature.suite = Suite::Root as u16;
    }
    assert_eq!(signatures.len(), MAX_SIGNATURES);
    let full = sealed_with(largest, &mut signatures);
    assert!(full.len() * 3 <= MAX_ENVELOPE);
    assert_eq!(
        open::<Script>(&full).unwrap().signatures().count(),
        MAX_SIGNATURES
    );

    let refused = refused::<Lineage>;
    let small = sealed(document::<Lineage>(), &[1]);
    for root_len in [MAX_ROOT + 1, MAX_ROOT * 10, u32::MAX as usize] {
        let mut long = small.clone();
        let len = u32::try_from(root_len).unwrap().to_le_bytes();
        long[LENGTH_AT..LENGTH_AT + 4].copy_from_slice(&len);
        assert_eq!(refused(&long), Some(Error::Long), "{root_len}");
    }
    for count in [MAX_SIGNATURES + 1, MAX_SIGNATURES * 10, 255] {
        let mut many = small.clone();
        many[COUNT_AT] = u8::try_from(count).unwrap();
        assert_eq!(refused(&many), Some(Error::Count), "{count}");
    }
    let padding = vec![0; MAX_ENVELOPE - small.len() - (2 + KEY_ID + 4)];
    let mut exact = small;
    exact[COUNT_AT] = 2;
    exact.extend_from_slice(&[0xff; 2 + KEY_ID]);
    exact.extend_from_slice(&u32::try_from(padding.len()).unwrap().to_le_bytes());
    exact.extend_from_slice(&padding);
    assert_eq!((exact.len(), refused(&exact)), (MAX_ENVELOPE, None));
    exact.push(0);
    assert_eq!(refused(&exact), Some(Error::Long));
    assert_eq!(refused(&vec![0; MAX_ENVELOPE * 10]), Some(Error::Long));
}
