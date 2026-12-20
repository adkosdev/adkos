extern crate std;

use std::vec;
use std::vec::Vec;

use adkos_sign::{PUBLIC_KEY, ROOT_PUBLIC_KEY, ROOT_SEED, ROOT_SIGNATURE, SEED, SIGNATURE};

use super::*;

const ROOT: &[u8] = b"a root record";

fn count(envelope: &Envelope<'_>, keys: &[PublicKey<'_>]) -> usize {
    envelope.signed_by(&Signers::new(keys).unwrap())
}

fn hybrid_record(seed: u8) -> Vec<u8> {
    let mut record = (Suite::Hybrid as u16).to_le_bytes().to_vec();
    record.extend_from_slice(&adkos_sign::public_key(&[seed; SEED]));
    record
}

fn hybrid_signature(seed: u8, kind: Kind, root: &[u8]) -> [u8; SIGNATURE] {
    let mut buffer = [0; MESSAGE_BYTES];
    let message = message(kind, root, &mut buffer).unwrap();
    adkos_sign::sign(&[seed; SEED], message).unwrap()
}

/// An envelope of `kind` over `root` signed by the hybrid keys of `seeds`.
fn sealed(kind: Kind, root: &[u8], seeds: &[u8]) -> Vec<u8> {
    let records: Vec<Vec<u8>> = seeds.iter().map(|seed| hybrid_record(*seed)).collect();
    let ids: Vec<[u8; KEY_ID]> = records
        .iter()
        .map(|record| PublicKey::read(record).unwrap().id())
        .collect();
    let bytes: Vec<[u8; SIGNATURE]> = seeds
        .iter()
        .map(|seed| hybrid_signature(*seed, kind, root))
        .collect();
    let mut signatures: Vec<Signature<'_>> = ids
        .iter()
        .zip(&bytes)
        .map(|(key_id, bytes)| Signature {
            suite: Suite::Hybrid as u16,
            key_id,
            bytes,
        })
        .collect();
    let mut out = vec![0; MAX_ENVELOPE];
    let len = seal(kind, root, &mut signatures, &mut out).unwrap();
    out.truncate(len);
    out
}

/// Offsets in an envelope over [`ROOT`].
const KIND_AT: usize = MAGIC.len();
const COUNT_AT: usize = KIND_AT + 2 + 4 + ROOT.len();
const FIRST_SIGNATURE: usize = COUNT_AT + 1;

#[test]
fn every_kind_has_its_own_short_domain_and_three_is_never_used() {
    for (index, kind) in Kind::ALL.iter().enumerate() {
        let domain = kind.domain();
        assert!(domain.len() <= MAX_DOMAIN && domain.ends_with(&[0]));
        assert!(domain.starts_with(b"adkos-"));
        assert!(
            Kind::ALL[..index]
                .iter()
                .all(|other| other.domain() != domain)
        );
    }
    assert_eq!(Kind::from_u16(3), None);
    let mut envelope = sealed(Kind::Package, ROOT, &[1]);
    envelope[KIND_AT..KIND_AT + 2].copy_from_slice(&3u16.to_le_bytes());
    assert_eq!(open(&envelope, Kind::Package), Err(Error::UnknownKind));
}

#[test]
fn a_threshold_counts_each_key_once_and_only_keys_that_signed() {
    let envelope = sealed(Kind::IndexRoot, ROOT, &[1, 2]);
    let opened = open(&envelope, Kind::IndexRoot).unwrap();
    assert_eq!(opened.root, ROOT);
    let (one, two, three) = (hybrid_record(1), hybrid_record(2), hybrid_record(3));
    let [one, two, three] = [&one, &two, &three].map(|record| PublicKey::read(record).unwrap());
    assert_eq!(count(&opened, &[one, two]), 2);
    assert_eq!(count(&opened, &[three, two]), 1);
    assert_eq!(count(&opened, &[three]), 0);
    assert_eq!(count(&opened, &[]), 0);
    assert_eq!(Signers::new(&[one, one]).err(), Some(Error::SharedKey));
}

#[test]
fn a_signature_of_one_kind_never_counts_for_another() {
    let envelope = sealed(Kind::Package, ROOT, &[1]);
    let mut moved = envelope.clone();
    moved[KIND_AT..KIND_AT + 2].copy_from_slice(&(Kind::Profile as u16).to_le_bytes());
    assert_eq!(open(&envelope, Kind::Profile), Err(Error::WrongKind));
    let moved = open(&moved, Kind::Profile).unwrap();
    let record = hybrid_record(1);
    assert_eq!(count(&moved, &[PublicKey::read(&record).unwrap()]), 0);
}

#[test]
fn the_identity_ignores_the_signatures() {
    let one = sealed(Kind::Script, ROOT, &[1]);
    let two = sealed(Kind::Script, ROOT, &[2]);
    let other = sealed(Kind::Script, b"another root", &[1]);
    let identity = |bytes: &[u8]| open(bytes, Kind::Script).unwrap().identity();
    assert_eq!(identity(&one), identity(&two));
    assert_ne!(identity(&one), identity(&other));
    let mut expected = adkos_sign::Sha512::default();
    expected.update(b"adkos-script-1\0");
    expected.update(ROOT);
    assert_eq!(identity(&one), expected.finish());
}

#[test]
fn the_layout_is_refused_whole_when_anything_is_off() {
    let envelope = sealed(Kind::Lineage, ROOT, &[1]);
    let refused = |bytes: &[u8]| open(bytes, Kind::Lineage).err();
    assert_eq!(refused(&envelope), None);
    assert_eq!(refused(&envelope[..envelope.len() - 1]), Some(Error::Short));
    assert_eq!(
        refused(&[envelope.as_slice(), &[0]].concat()),
        Some(Error::Trailing)
    );
    let mut magic = envelope.clone();
    magic[0] = b'b';
    assert_eq!(refused(&magic), Some(Error::Magic));
    let mut long_root = envelope.clone();
    long_root[KIND_AT + 2..KIND_AT + 6].copy_from_slice(&4081u32.to_le_bytes());
    assert_eq!(refused(&long_root), Some(Error::Long));
    for count in [0, 9] {
        let mut wrong = envelope.clone();
        wrong[COUNT_AT] = count;
        assert_eq!(refused(&wrong), Some(Error::Count));
    }
    assert_eq!(refused(&vec![0; MAX_ENVELOPE + 1]), Some(Error::Long));
}

#[test]
fn signatures_are_sorted_unique_and_of_their_suite_s_length() {
    let envelope = sealed(Kind::Advisory, ROOT, &[1, 2]);
    let refused = |bytes: &[u8]| open(bytes, Kind::Advisory).err();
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
fn a_signature_of_an_unknown_suite_is_skipped_and_never_counts() {
    let record = hybrid_record(1);
    let key = PublicKey::read(&record).unwrap();
    let id = key.id();
    let bytes = [7; 10];
    let mut signatures = [Signature {
        suite: 99,
        key_id: &id,
        bytes: &bytes,
    }];
    let mut out = vec![0; 1024];
    let len = seal(Kind::Package, ROOT, &mut signatures, &mut out).unwrap();
    let opened = open(&out[..len], Kind::Package).unwrap();
    assert_eq!(opened.signatures().count(), 1);
    assert_eq!(count(&opened, &[key]), 0);
}

#[test]
fn a_root_key_counts_only_with_a_signature_of_its_own_suite() {
    let seed = [5; ROOT_SEED];
    let mut record = (Suite::Root as u16).to_le_bytes().to_vec();
    record.extend_from_slice(&adkos_sign::root_public_key(&seed));
    let key = PublicKey::read(&record).unwrap();
    let id = key.id();
    let mut buffer = [0; MESSAGE_BYTES];
    let signed = message(Kind::IndexRoot, ROOT, &mut buffer).unwrap();
    let mut full = vec![0; ROOT_SIGNATURE];
    adkos_sign::root_sign(&seed, signed, (&mut full[..]).try_into().unwrap()).unwrap();
    let envelope = |suite: Suite, bytes: &[u8]| {
        let mut signatures = [Signature {
            suite: suite as u16,
            key_id: &id,
            bytes,
        }];
        let mut out = vec![0; MAX_ENVELOPE];
        let len = seal(Kind::IndexRoot, ROOT, &mut signatures, &mut out).unwrap();
        out.truncate(len);
        out
    };
    let whole = envelope(Suite::Root, &full);
    assert_eq!(count(&open(&whole, Kind::IndexRoot).unwrap(), &[key]), 1);
    let downgraded = envelope(Suite::Hybrid, &full[..SIGNATURE]);
    assert_eq!(
        count(&open(&downgraded, Kind::IndexRoot).unwrap(), &[key]),
        0
    );
    let mut twin = (Suite::Hybrid as u16).to_le_bytes().to_vec();
    twin.extend_from_slice(&record[2..2 + PUBLIC_KEY]);
    let twin = PublicKey::read(&twin).unwrap();
    assert_eq!(
        Signers::new(&[key, twin]).err(),
        Some(Error::SharedKey),
        "the hybrid part cut from a root signature would count a second time"
    );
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
    let mut unknown = record.clone();
    unknown[0] = 3;
    assert_eq!(PublicKey::read(&unknown), Err(Error::UnknownSuite));
    let mut root = (Suite::Root as u16).to_le_bytes().to_vec();
    root.extend_from_slice(&[0; ROOT_PUBLIC_KEY]);
    assert_eq!(PublicKey::read(&root).unwrap().suite(), Suite::Root);
    assert_eq!(record.len(), 2 + PUBLIC_KEY);
}

#[test]
fn keys_that_share_an_algorithm_s_key_are_one_key() {
    let (one, two) = (hybrid_record(1), hybrid_record(2));
    let mut root = one.clone();
    root[..2].copy_from_slice(&(Suite::Root as u16).to_le_bytes());
    root.extend_from_slice(&[9; ROOT_PUBLIC_KEY - PUBLIC_KEY]);
    let mut mixed = two.clone();
    mixed[2..34].copy_from_slice(&one[2..34]);
    let [one, two, root, mixed] =
        [&one, &two, &root, &mixed].map(|record| PublicKey::read(record).unwrap());
    assert!(!one.shares_part_with(&two));
    assert!(one.shares_part_with(&root));
    assert!(one.shares_part_with(&mixed));
    assert_ne!(one.id(), root.id());
}

#[test]
fn a_root_record_is_one_wire_body() {
    assert_eq!(MAX_ROOT, adkos_wire::MAX_BODY);
}

#[test]
fn sealing_refuses_what_opening_would() {
    let mut out = vec![0; MAX_ENVELOPE];
    assert_eq!(
        seal(Kind::Package, ROOT, &mut [], &mut out),
        Err(Error::Count)
    );
    let id = [0; KEY_ID];
    let one = Signature {
        suite: 99,
        key_id: &id,
        bytes: &[],
    };
    assert_eq!(
        seal(Kind::Package, &[0; MAX_ROOT + 1], &mut [one], &mut out),
        Err(Error::Long)
    );
    assert_eq!(
        seal(Kind::Package, ROOT, &mut [one, one], &mut out),
        Err(Error::Order)
    );
    assert_eq!(
        seal(Kind::Package, ROOT, &mut [one], &mut out[..10]),
        Err(Error::Full)
    );
}

#[test]
fn envelopes_take_their_limits_and_refuse_ten_times_them() {
    let root = vec![7; MAX_ROOT];
    let full = sealed(Kind::Script, &root, &[1, 2, 3, 4, 5, 6, 7, 8]);
    let envelope = open(&full, Kind::Script).unwrap();
    assert_eq!(envelope.root.len(), MAX_ROOT);
    assert!(full.len() <= MAX_ENVELOPE);
    let refused = |bytes: &[u8]| open(bytes, Kind::Lineage).err();
    let small = sealed(Kind::Lineage, ROOT, &[1]);
    for root_len in [MAX_ROOT + 1, MAX_ROOT * 10, u32::MAX as usize] {
        let mut long = small.clone();
        let len = u32::try_from(root_len).unwrap().to_le_bytes();
        long[KIND_AT + 2..KIND_AT + 6].copy_from_slice(&len);
        assert_eq!(refused(&long), Some(Error::Long), "{root_len}");
    }
    for count in [
        MAX_SIGNATURES + 1,
        MAX_SIGNATURES * 10,
        usize::from(u8::MAX),
    ] {
        let mut many = small.clone();
        many[COUNT_AT] = u8::try_from(count).unwrap();
        assert_eq!(refused(&many), Some(Error::Count), "{count}");
    }
    assert_eq!(refused(&vec![0; MAX_ENVELOPE * 10]), Some(Error::Long));
    let filler = 2 + KEY_ID + 4;
    let padding = vec![0; MAX_ENVELOPE - small.len() - filler];
    let last = [0xff; KEY_ID];
    let mut exact = small.clone();
    exact[COUNT_AT] = 2;
    exact.extend_from_slice(&0xffff_u16.to_le_bytes());
    exact.extend_from_slice(&last);
    exact.extend_from_slice(&u32::try_from(padding.len()).unwrap().to_le_bytes());
    exact.extend_from_slice(&padding);
    assert_eq!(exact.len(), MAX_ENVELOPE);
    assert_eq!(refused(&exact), None);
    exact.push(0);
    assert_eq!(refused(&exact), Some(Error::Long));
    let record = hybrid_record(1);
    let id = PublicKey::read(&record).unwrap().id();
    let bytes = hybrid_signature(1, Kind::Lineage, ROOT);
    let one = Signature {
        suite: Suite::Hybrid as u16,
        key_id: &id,
        bytes: &bytes,
    };
    let mut out = vec![0; MAX_ENVELOPE];
    for count in [MAX_SIGNATURES + 1, MAX_SIGNATURES * 10] {
        let mut signatures = vec![one; count];
        assert_eq!(
            seal(Kind::Lineage, ROOT, &mut signatures, &mut out),
            Err(Error::Count)
        );
    }
    assert_eq!(
        seal(Kind::Lineage, &vec![0; MAX_ROOT * 10], &mut [one], &mut out),
        Err(Error::Long)
    );
}

#[test]
fn the_message_buffer_holds_the_longest_domain_and_root_and_no_more() {
    let longest = Kind::ALL
        .iter()
        .map(|kind| kind.domain().len())
        .max()
        .unwrap();
    assert_eq!(longest, MAX_DOMAIN);
    assert_eq!(MESSAGE_BYTES, longest + MAX_ROOT);
}
