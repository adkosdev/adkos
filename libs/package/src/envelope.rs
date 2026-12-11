//! The `adkos-signed-1` envelope: magic, kind, the root record and its
//! signatures, all little-endian. A signature covers the kind's domain, a
//! zero byte and the root record, so a signature of one kind of document
//! never passes for another.

use alloc::vec::Vec;

use adkos_sign::{PUBLIC_KEY, SIGNATURE, sha512};
use adkos_wire::MAX_BODY;

pub const MAGIC: &[u8; 14] = b"adkos-signed-1";
/// The largest envelope, so eight signatures of the root suite fit.
pub const MAX_ENVELOPE: usize = 192 * 1024;
pub const MAX_SIGNATURES: usize = 8;
/// Ed25519 and ML-DSA-65, both verified.
pub const SUITE_HYBRID: u16 = 1;
const KEY_DOMAIN: &[u8] = b"adkos-key-1\0";

/// What document an envelope holds; it picks the signing domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Package = 1,
    Profile = 2,
}

impl Kind {
    const fn domain(self) -> &'static [u8] {
        match self {
            Self::Package => b"adkos-package-1\0",
            Self::Profile => b"adkos-profile-1\0",
        }
    }
}

/// One signature of an envelope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Signature<'a> {
    pub suite: u16,
    pub key_id: [u8; 64],
    pub bytes: &'a [u8],
}

/// The identifier of a hybrid public key: SHA-512 of `adkos-key-1`, a zero
/// byte, the suite and the key.
#[must_use]
pub fn key_id(public: &[u8; PUBLIC_KEY]) -> [u8; 64] {
    let mut message = Vec::from(KEY_DOMAIN);
    message.extend_from_slice(&SUITE_HYBRID.to_le_bytes());
    message.extend_from_slice(public);
    sha512(&message)
}

/// What a key signs for `root` in an envelope of `kind`.
#[must_use]
pub fn signed_message(kind: Kind, root: &[u8]) -> Vec<u8> {
    let mut message = Vec::from(kind.domain());
    message.extend_from_slice(root);
    message
}

/// Signs `root` with `seed` and wraps it; `None` when the root is too large
/// or ML-DSA gives up.
#[must_use]
pub fn seal(kind: Kind, root: &[u8], seed: &[u8; adkos_sign::SEED]) -> Option<Vec<u8>> {
    if root.len() > MAX_BODY {
        return None;
    }
    let signature = adkos_sign::sign(seed, &signed_message(kind, root))?;
    let key_id = key_id(&adkos_sign::public_key(seed));
    let mut bytes = Vec::from(&MAGIC[..]);
    bytes.extend_from_slice(&(kind as u16).to_le_bytes());
    bytes.extend_from_slice(&u32::try_from(root.len()).ok()?.to_le_bytes());
    bytes.extend_from_slice(root);
    bytes.push(1);
    bytes.extend_from_slice(&SUITE_HYBRID.to_le_bytes());
    bytes.extend_from_slice(&key_id);
    bytes.extend_from_slice(&u32::try_from(SIGNATURE).ok()?.to_le_bytes());
    bytes.extend_from_slice(&signature);
    Some(bytes)
}

/// Reads an envelope of `kind` and gives its root record once a signature
/// of `publisher` verifies; `None` for anything malformed, extra or
/// unsigned.
#[must_use]
pub fn open<'a>(bytes: &'a [u8], kind: Kind, publisher: &[u8; PUBLIC_KEY]) -> Option<&'a [u8]> {
    let (root, signatures) = parse(bytes, kind)?;
    let wanted = key_id(publisher);
    let message = signed_message(kind, root);
    let signature = signatures
        .iter()
        .find(|signature| signature.key_id == wanted)?;
    let signature: &[u8; SIGNATURE] = signature.bytes.try_into().ok()?;
    adkos_sign::verify(publisher, &message, signature).then_some(root)
}

/// Splits an envelope into its root and signatures, checking the layout
/// and the rules of signatures: 1 to 8, ordered by key id, none twice, a
/// known suite with its own length.
#[must_use]
pub fn parse(bytes: &[u8], kind: Kind) -> Option<(&[u8], Vec<Signature<'_>>)> {
    if bytes.len() > MAX_ENVELOPE {
        return None;
    }
    let mut reader = Reader(bytes);
    if reader.take(MAGIC.len())? != MAGIC || reader.u16()? != kind as u16 {
        return None;
    }
    let len = usize::try_from(reader.u32()?)
        .ok()
        .filter(|&len| len <= MAX_BODY)?;
    let root = reader.take(len)?;
    let count = usize::from(*reader.take(1)?.first()?);
    if !(1..=MAX_SIGNATURES).contains(&count) {
        return None;
    }
    let mut signatures: Vec<Signature<'_>> = Vec::with_capacity(count);
    for _ in 0..count {
        let suite = reader.u16()?;
        let key_id: [u8; 64] = reader.take(64)?.try_into().ok()?;
        let len = usize::try_from(reader.u32()?).ok()?;
        let signature = Signature {
            suite,
            key_id,
            bytes: reader.take(len)?,
        };
        let ordered = signatures
            .last()
            .is_none_or(|before| before.key_id < key_id);
        if !ordered || (suite == SUITE_HYBRID && len != SIGNATURE) {
            return None;
        }
        signatures.push(signature);
    }
    reader.0.is_empty().then_some((root, signatures))
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(taken)
    }

    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.take(2)?.try_into().ok()?))
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }
}
