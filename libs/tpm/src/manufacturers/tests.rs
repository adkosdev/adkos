//! Each folder under `manufacturers/` holds exactly the files listed in
//! `list.rs`, sorted. Every certificate is listed in its README with
//! its SHA-256 and kept once. Every anchor is a root that signs itself, or
//! one a CA of `issuers/` that signs itself has signed. Every intermediate
//! is signed by another CA of the store whose name is its issuer's, in a
//! way the chain check links (byte for byte, or for an anchor once
//! `PrintableString` is read as `UTF8String`), up to an anchor. Anchors
//! have names of their own, the signatures the store vouches for in
//! `strict` are exactly those of its anchors on its CAs, and `strict` can
//! take every one a P-256 CA needs.

extern crate std;

use core::fmt::Write as _;
use std::format;
use std::string::String;
use std::vec::Vec;

use adkos_bytes::be;
use adkos_crypto::sha256;
use untrusted::{Input, Reader};
use webpki::anchor_from_trusted_cert;

use super::list::{ISSUERS, ISSUERS_NAMES};
use super::{
    ANCHORS_NAMES, CAS, INTERMEDIATES_NAMES, PROCESSOR_CAS, names_anchor, signed_by_store,
};
use crate::genuine::{ALL, PROVEN};

const README: &str = include_str!("../../manufacturers/README.md");

/// The certificates of `folder`, with their paths under `manufacturers/`.
fn folder(folder: &str, names: &[&str], ders: &[&'static [u8]]) -> Vec<(String, &'static [u8])> {
    names
        .iter()
        .zip(ders)
        .map(|(name, der)| (format!("{folder}/{name}.bin"), *der))
        .collect()
}

fn anchors() -> Vec<(String, &'static [u8])> {
    folder("anchors", ANCHORS_NAMES, CAS.anchors)
}

fn intermediates() -> Vec<(String, &'static [u8])> {
    folder("intermediates", INTERMEDIATES_NAMES, CAS.intermediates)
}

fn issuers() -> Vec<(String, &'static [u8])> {
    folder("issuers", ISSUERS_NAMES, ISSUERS)
}

fn parts(path: &str, der: &'static [u8]) -> Parts {
    Parts::of(der).unwrap_or_else(|| panic!("{path} cannot be read"))
}

#[test]
#[cfg_attr(
    miri,
    ignore = "reads every certificate of the store: hours under Miri"
)]
fn every_certificate_is_listed_with_its_hash_and_kept_once() {
    let all: Vec<_> = [anchors(), intermediates(), issuers()].concat();
    for (path, der) in &all {
        let hash = sha256(der).iter().fold(String::new(), |mut hex, byte| {
            write!(hex, "{byte:02x}").unwrap();
            hex
        });
        let row = format!("| `{path}` | `{hash}` |");
        assert!(
            README.contains(&row),
            "{path} is not listed with its SHA-256"
        );
        let copies = all.iter().filter(|(_, other)| other == der).count();
        assert_eq!(copies, 1, "{path} is kept more than once");
    }
    let rows = README
        .lines()
        .filter(|line| line.starts_with("| `"))
        .count();
    assert_eq!(rows, all.len(), "the README lists a file that is not there");
}

#[test]
#[cfg_attr(miri, ignore = "Miri isolates the test from the file system")]
fn each_folder_holds_exactly_the_files_listed() {
    let lists = [
        ("anchors", ANCHORS_NAMES),
        ("intermediates", INTERMEDIATES_NAMES),
        ("issuers", ISSUERS_NAMES),
    ];
    for (folder, names) in lists {
        let path = format!("{}/manufacturers/{folder}", env!("CARGO_MANIFEST_DIR"));
        let mut files: Vec<String> = std::fs::read_dir(&path)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .map(|file| file.strip_suffix(".bin").expect("only .bin files").into())
            .collect();
        files.sort();
        assert_eq!(
            files, names,
            "list.rs and {folder}/ differ, or the list is not sorted"
        );
    }
}

/// Only a build with the `test-manufacturer` feature trusts the boot
/// scenarios' test CA, whose key is published.
#[test]
#[cfg(not(feature = "test-manufacturer"))]
fn the_scenarios_test_ca_is_not_trusted() {
    let test_ca: &[u8] = include_bytes!("../../manufacturers/scenarios/ek-ca.bin");
    assert_eq!(CAS.anchors.len(), ANCHORS_NAMES.len());
    assert!(!CAS.anchors.contains(&test_ca));
    assert!(!PROCESSOR_CAS.anchors.contains(&test_ca));
}

/// The processor's CAs are Intel's on-die root, and only it, among the
/// CAs the store trusts.
#[test]
fn only_intels_on_die_root_is_a_processors() {
    let on_die = ANCHORS_NAMES
        .iter()
        .position(|name| *name == "intel-ondie-root-ca")
        .map(|index| CAS.anchors[index]);
    assert_eq!(on_die, Some(PROCESSOR_CAS.anchors[0]));
    let shipped = PROCESSOR_CAS.anchors.len() - usize::from(cfg!(feature = "test-manufacturer"));
    assert_eq!(shipped, 1);
    assert!(
        PROCESSOR_CAS
            .anchors
            .iter()
            .all(|der| CAS.anchors.contains(der))
    );
    assert_eq!(PROCESSOR_CAS.intermediates, CAS.intermediates);
}

#[test]
#[cfg_attr(
    miri,
    ignore = "reads every certificate of the store: hours under Miri"
)]
fn every_anchor_is_a_root() {
    let issuers: Vec<Parts> = issuers()
        .iter()
        .map(|(path, der)| parts(path, der))
        .collect();
    for issuer in &issuers {
        assert!(issuer.subject == issuer.issuer && issuer.signed(issuer));
    }
    for (path, der) in anchors() {
        assert!(anchor_from_trusted_cert(&der.into()).is_ok(), "{path}");
        let anchor = parts(&path, der);
        let self_signed = anchor.subject == anchor.issuer && anchor.signed(&anchor);
        let by_issuer = issuers
            .iter()
            .any(|issuer| issuer.subject == anchor.issuer && issuer.signed(&anchor));
        assert!(self_signed || by_issuer, "{path} is not a root");
    }
}

#[test]
#[cfg_attr(
    miri,
    ignore = "reads every certificate of the store: hours under Miri"
)]
fn every_intermediate_is_linked_and_signed_up_to_an_anchor() {
    let anchors: Vec<Parts> = anchors()
        .iter()
        .map(|(path, der)| parts(path, der))
        .collect();
    let intermediates: Vec<(String, Parts)> = intermediates()
        .into_iter()
        .map(|(path, der)| {
            let parts = parts(&path, der);
            (path, parts)
        })
        .collect();
    for (path, start) in &intermediates {
        let mut ca = start;
        let mut steps = 0;
        while !anchors.iter().any(|anchor| links(anchor, ca)) {
            let (_, issuer) = intermediates
                .iter()
                .find(|(_, other)| {
                    !core::ptr::eq(other, ca) && other.subject == ca.issuer && other.signed(ca)
                })
                .unwrap_or_else(|| panic!("{path}: a CA of its chain has no issuer in the store"));
            ca = issuer;
            steps += 1;
            assert!(steps <= intermediates.len(), "{path} is in a loop");
        }
    }
}

#[test]
fn anchors_have_names_of_their_own() {
    let anchors: Vec<Parts> = anchors()
        .iter()
        .map(|(path, der)| parts(path, der))
        .collect();
    for (index, anchor) in anchors.iter().enumerate() {
        let others = anchors.iter().skip(index + 1);
        let clashes = others.filter(|other| {
            names_anchor(anchor.subject, other.subject)
                || names_anchor(other.subject, anchor.subject)
        });
        assert_eq!(clashes.count(), 0, "two anchors share a name");
    }
}

#[test]
#[cfg_attr(
    miri,
    ignore = "reads every certificate of the store: hours under Miri"
)]
fn the_store_vouches_for_exactly_the_signatures_its_anchors_made() {
    let anchors: Vec<Parts> = anchors()
        .iter()
        .map(|(path, der)| parts(path, der))
        .collect();
    for (path, der) in intermediates() {
        let ca = parts(&path, der);
        for anchor in &anchors {
            let vouched = signed_by_store(anchor.key, ca.signed, ca.signature);
            assert_eq!(vouched, links(anchor, &ca), "{path}");
        }
        let mut changed = ca.signature.to_vec();
        let last = changed.len() - 1;
        changed[last] ^= 1;
        let mut other_bytes = ca.signed.to_vec();
        other_bytes[0] ^= 1;
        assert!(
            anchors.iter().all(|anchor| {
                !signed_by_store(anchor.key, ca.signed, &changed)
                    && !signed_by_store(anchor.key, ca.signed, &ca.signature[1..])
                    && !signed_by_store(anchor.key, &other_bytes, ca.signature)
            }),
            "{path}"
        );
        let used = (
            ca.signature_algorithm,
            anchors.iter().find(|anchor| links(anchor, &ca)),
        );
        if let (algorithm, Some(anchor)) = used {
            let p256 = ca
                .key_algorithm
                .ends_with(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]);
            let p384_root = anchor
                .key_algorithm
                .ends_with(&[0x2b, 0x81, 0x04, 0x00, 0x22]);
            if p256 && p384_root {
                assert!(
                    PROVEN.iter().any(|known| known.public_key_alg_id().as_ref()
                        == anchor.key_algorithm
                        && known.signature_alg_id().as_ref() == algorithm),
                    "{path}: strict cannot take its root's signature"
                );
            }
        }
    }
}

/// Whether `ca` names `anchor` as its issuer as the chain check links them,
/// and `anchor` signed it.
fn links(anchor: &Parts, ca: &Parts) -> bool {
    names_anchor(anchor.subject, ca.issuer) && anchor.signed(ca)
}

/// What the test needs of a certificate (RFC 5280, section 4.1).
struct Parts {
    signed: &'static [u8],
    signature_algorithm: &'static [u8],
    signature: &'static [u8],
    issuer: &'static [u8],
    subject: &'static [u8],
    key_algorithm: &'static [u8],
    key: &'static [u8],
}

impl Parts {
    /// Whether this CA's key signed `ca`. Intel's root writes a `NULL`
    /// parameter after its ECDSA algorithm, which RFC 5758 leaves out.
    fn signed(&self, ca: &Self) -> bool {
        let algorithm_of_ca = ca.signature_algorithm;
        let without_null = algorithm_of_ca.strip_suffix(&[0x05, 0x00]);
        ALL.iter().any(|algorithm| {
            let id = algorithm.signature_alg_id();
            (id.as_ref() == algorithm_of_ca || Some(id.as_ref()) == without_null)
                && algorithm.public_key_alg_id().as_ref() == self.key_algorithm
                && algorithm
                    .verify_signature(self.key, ca.signed, ca.signature)
                    .is_ok()
        })
    }

    fn of(der: &'static [u8]) -> Option<Self> {
        let [certificate] = fields::<1>(der)?;
        let mut reader = Reader::new(Input::from(certificate.1));
        let (signed, (_, body)) = reader.read_partial(|reader| tlv(reader).ok_or(())).ok()?;
        let (_, algorithm) = tlv(&mut reader)?;
        let (_, bits) = tlv(&mut reader)?;
        let mut body = Reader::new(Input::from(body));
        if body.peek(0xa0) {
            tlv(&mut body)?;
        }
        let mut next = || tlv(&mut body).map(|(_, value)| value);
        let (_serial, _algorithm, issuer, _validity, subject, key_info) =
            (next()?, next()?, next()?, next()?, next()?, next()?);
        let [key_algorithm, key] = fields::<2>(key_info)?;
        Some(Self {
            signed: signed.as_slice_less_safe(),
            signature_algorithm: algorithm,
            signature: bits.strip_prefix(&[0])?,
            issuer,
            subject,
            key_algorithm: key_algorithm.1,
            key: key.1.strip_prefix(&[0])?,
        })
    }
}

/// The `N` DER fields that make up `der`, as tag and value.
fn fields<const N: usize>(der: &'static [u8]) -> Option<[(u8, &'static [u8]); N]> {
    let mut reader = Reader::new(Input::from(der));
    let mut found = Vec::new();
    while !reader.at_end() {
        found.push(tlv(&mut reader)?);
    }
    found.try_into().ok()
}

/// One DER field: its tag and value.
fn tlv<'a>(reader: &mut Reader<'a>) -> Option<(u8, &'a [u8])> {
    let tag = reader.read_byte().ok()?;
    let first = reader.read_byte().ok()?;
    let length = match first {
        0..=0x7f => usize::from(first),
        0x81 => usize::from(reader.read_byte().ok()?),
        0x82 => usize::from(be::u16([
            reader.read_byte().ok()?,
            reader.read_byte().ok()?,
        ])),
        _ => return None,
    };
    let value = reader.read_bytes(length).ok()?;
    Some((tag, value.as_slice_less_safe()))
}
