//! `adkos-signed-1`: the one envelope of every signed document that the base
//! reads after boot (packages, profiles, the roles of a store's index, key
//! lineage, advisories and scripts), as `docs/capsules.md` (Signed
//! documents) specifies it.
//!
//! An envelope is a kind of document, the level of its records and a root
//! record of at most 4080 bytes, followed by one to sixteen signatures,
//! sorted by key identifier. Each signature covers
//! `domain ‖ 0x00 ‖ key identifier ‖ identity`, where the domain is the
//! document's [`Kind`] and its identity the digest of its root record, so a
//! signature never counts for another key, kind, format, struct or level.
//! [`open`] checks only the layout; [`Envelope::signed`] hands over the
//! document once enough of the [`Signers`] a policy names signed it.
//!
//! Crypto: wraps adkos-sign
//!
//! Attack: `fuzz signed_envelope`
#![no_std]
#![forbid(unsafe_code)]

mod key;

use core::marker::PhantomData;
use core::num::NonZeroUsize;

use adkos_bytes::Fields;
use adkos_wire::Record;

pub use key::{KEY_ID, PublicKey, Signers, Suite};

/// The first bytes of every envelope.
pub const MAGIC: &[u8; 15] = b"adkos-signed-1\0";
/// The largest envelope: three times what as many signatures as it carries take
/// in the largest suite, so that a base that does not know a later and larger
/// suite still reads the signatures beside it.
pub const MAX_ENVELOPE: usize = 1024 * 1024;
/// The largest root record, one wire body.
pub const MAX_ROOT: usize = adkos_wire::MAX_BODY;
/// The longest domain of a [`Kind`], with its 0.
const MAX_DOMAIN: usize = 24;
/// Bytes in a document's identity: a SHA-512.
pub const IDENTITY: usize = 64;
/// Bytes that hold any signed message.
pub const MAX_MESSAGE: usize = MAX_DOMAIN + KEY_ID + IDENTITY;
/// The most signatures an envelope carries: those of eight signers who sign
/// with an old and a new suite.
pub const MAX_SIGNATURES: usize = 16;

/// Why an envelope was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The bytes end before a field does.
    Short,
    /// Bytes are left after the last signature.
    Trailing,
    /// Larger than [`MAX_ENVELOPE`], or a root longer than [`MAX_ROOT`].
    Long,
    /// Not an `adkos-signed-1` envelope.
    Magic,
    /// A kind this base does not know.
    UnknownKind,
    /// Another kind of document than the one expected.
    WrongKind,
    /// No signature, or more than [`MAX_SIGNATURES`].
    Count,
    /// A signature of a known suite whose length is not that suite's.
    SignatureLength,
    /// Signatures out of order, or two with the same key identifier.
    Order,
    /// A buffer too small to write into.
    Full,
    /// A key record of a suite this base does not know.
    UnknownSuite,
    /// A key record whose length is not its suite's.
    KeyLength,
    /// Two keys of one policy that share the key of an algorithm, which
    /// would let one signer count twice.
    SharedKey,
    /// A root record that does not decode as its struct.
    Root(adkos_wire::Error),
    /// Fewer of the policy's keys signed than it asks for.
    Unsigned,
}

/// What a signed document is; it chooses the signature's domain. Kind 3,
/// a store file of its own, was withdrawn (the store file is the bundle of
/// the index root) and is never given again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A capsule package's manifest.
    Package = 1,
    /// A profile, signed by the machine's owners or a fleet.
    Profile = 2,
    /// The root role of a store's index, which names the other roles' keys.
    IndexRoot = 4,
    /// The targets role: the catalog of packages.
    IndexTargets = 5,
    /// The snapshot role: the current version of every targets document.
    IndexSnapshot = 6,
    /// The timestamp role: the current snapshot, renewed often.
    IndexTimestamp = 7,
    /// An old key signing its successor.
    Lineage = 8,
    /// A security advisory.
    Advisory = 9,
    /// A shell script.
    Script = 10,
}

impl Kind {
    const ALL: [Self; 9] = [
        Self::Package,
        Self::Profile,
        Self::IndexRoot,
        Self::IndexTargets,
        Self::IndexSnapshot,
        Self::IndexTimestamp,
        Self::Lineage,
        Self::Advisory,
        Self::Script,
    ];

    fn from_u16(value: u16) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| *kind as u16 == value)
    }

    /// The signature's domain, with its terminating 0.
    #[must_use]
    pub const fn domain(self) -> &'static [u8] {
        match self {
            Self::Package => b"adkos-package-1\0",
            Self::Profile => b"adkos-profile-1\0",
            Self::IndexRoot => b"adkos-index-root-1\0",
            Self::IndexTargets => b"adkos-index-targets-1\0",
            Self::IndexSnapshot => b"adkos-index-snapshot-1\0",
            Self::IndexTimestamp => b"adkos-index-timestamp-1\0",
            Self::Lineage => b"adkos-lineage-1\0",
            Self::Advisory => b"adkos-advisory-1\0",
            Self::Script => b"adkos-script-1\0",
        }
    }
}

/// One signature as the envelope carries it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Signature<'a> {
    /// A suite this base may not know; such a signature never counts.
    pub suite: u16,
    /// The [`PublicKey::id`] of the key that signed.
    pub key_id: &'a [u8; KEY_ID],
    /// The signatures of the suite's algorithms, one after another in the
    /// order Ed25519, ML-DSA-65, SLH-DSA.
    pub bytes: &'a [u8],
}

/// The struct that the root record of a kind of document holds.
pub trait Root: Record {
    const KIND: Kind;
}

/// A document out of its envelope, or about to go into one.
#[derive(Debug)]
pub struct Document<'a, T: Root> {
    level: u32,
    root: &'a [u8],
    record: PhantomData<fn() -> T>,
}

impl<'a, T: Root> Document<'a, T> {
    /// The document whose root record is `root`, written at `level`.
    pub fn new(level: u32, root: &'a [u8]) -> Result<Self, Error> {
        let document = Self::unchecked(level, root);
        document.read()?;
        Ok(document)
    }

    const fn unchecked(level: u32, root: &'a [u8]) -> Self {
        Self {
            level,
            root,
            record: PhantomData,
        }
    }

    /// The level of the root record and of all it names.
    #[must_use]
    pub const fn level(&self) -> u32 {
        self.level
    }

    /// The root record.
    pub fn read(&self) -> Result<T::Value<'a>, Error> {
        adkos_wire::record::<T>(self.level, self.root).map_err(Error::Root)
    }

    /// The document's identity: the digest of its root record, by which a
    /// [`adkos_wire::Ref`] names it. The envelope's own hash is not one, since
    /// signatures differ each time.
    #[must_use]
    pub fn identity(&self) -> [u8; IDENTITY] {
        sha512([T::DOMAIN, &self.level.to_le_bytes(), self.root])
    }

    /// The bytes that the signature of the key named `key_id` covers, written
    /// into `buffer`.
    pub fn message<'b>(
        &self,
        key_id: &[u8; KEY_ID],
        buffer: &'b mut [u8; MAX_MESSAGE],
    ) -> Result<&'b [u8], Error> {
        message(T::KIND, key_id, &self.identity(), buffer)
    }

    /// Writes the envelope of the document with `signatures`, sorting the
    /// slice itself by key identifier as the envelope lists them; returns the
    /// bytes written. After an error `out` holds nothing to use.
    pub fn seal(&self, signatures: &mut [Signature<'_>], out: &mut [u8]) -> Result<usize, Error> {
        signatures.sort_unstable_by_key(|signature| *signature.key_id);
        let mut writer = Writer { out, len: 0 };
        writer.put(MAGIC)?;
        writer.put(&(T::KIND as u16).to_le_bytes())?;
        writer.put(&self.level.to_le_bytes())?;
        writer.length(self.root.len())?;
        writer.put(self.root)?;
        writer.put(&[u8::try_from(signatures.len()).map_err(|_| Error::Count)?])?;
        for signature in signatures.iter() {
            writer.put(&signature.suite.to_le_bytes())?;
            writer.put(signature.key_id)?;
            writer.length(signature.bytes.len())?;
            writer.put(signature.bytes)?;
        }
        let len = writer.len;
        open::<T>(out.get(..len).ok_or(Error::Full)?)?;
        Ok(len)
    }
}

impl<T: Root> Clone for Document<'_, T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T: Root> Copy for Document<'_, T> {}

fn message<'b>(
    kind: Kind,
    key_id: &[u8; KEY_ID],
    identity: &[u8; IDENTITY],
    buffer: &'b mut [u8; MAX_MESSAGE],
) -> Result<&'b [u8], Error> {
    let mut writer = Writer {
        out: buffer,
        len: 0,
    };
    writer.put(kind.domain())?;
    writer.put(key_id)?;
    writer.put(identity)?;
    let Writer { out, len } = writer;
    out.get(..len).ok_or(Error::Full)
}

/// Hashes `parts` one after another, as [`adkos_wire::Ref`] asks for.
#[must_use]
pub fn sha512(parts: [&[u8]; 3]) -> [u8; 64] {
    let mut hash = adkos_sign::Sha512::default();
    for part in parts {
        hash.update(part);
    }
    hash.finish()
}

/// An envelope whose layout is valid; nothing about its signatures is
/// known until [`Envelope::signed`].
#[derive(Debug)]
pub struct Envelope<'a, T: Root> {
    document: Document<'a, T>,
    signatures: [Option<Signature<'a>>; MAX_SIGNATURES],
}

/// Reads the envelope of a document whose root record is a `T` and checks its
/// layout.
pub fn open<T: Root>(bytes: &[u8]) -> Result<Envelope<'_, T>, Error> {
    if bytes.len() > MAX_ENVELOPE {
        return Err(Error::Long);
    }
    let mut reader = Reader { bytes };
    if reader.take(MAGIC.len())? != MAGIC {
        return Err(Error::Magic);
    }
    let kind = Kind::from_u16(reader.u16()?).ok_or(Error::UnknownKind)?;
    if kind != T::KIND {
        return Err(Error::WrongKind);
    }
    let level = reader.u32()?;
    let root_len = reader.length()?;
    if root_len > MAX_ROOT {
        return Err(Error::Long);
    }
    let root = reader.take(root_len)?;
    let signatures = signatures(&mut reader)?;
    if !reader.bytes.is_empty() {
        return Err(Error::Trailing);
    }
    Ok(Envelope {
        document: Document::unchecked(level, root),
        signatures,
    })
}

fn signatures<'a>(
    reader: &mut Reader<'a>,
) -> Result<[Option<Signature<'a>>; MAX_SIGNATURES], Error> {
    let count = usize::from(reader.u8()?);
    if count == 0 || count > MAX_SIGNATURES {
        return Err(Error::Count);
    }
    let mut out = [None; MAX_SIGNATURES];
    let mut previous: Option<&[u8; KEY_ID]> = None;
    for slot in out.iter_mut().take(count) {
        let signature = signature(reader)?;
        if previous.is_some_and(|previous| previous >= signature.key_id) {
            return Err(Error::Order);
        }
        previous = Some(signature.key_id);
        *slot = Some(signature);
    }
    Ok(out)
}

fn signature<'a>(reader: &mut Reader<'a>) -> Result<Signature<'a>, Error> {
    let suite = reader.u16()?;
    let key_id = reader.take(KEY_ID)?.first_chunk().ok_or(Error::Short)?;
    let len = reader.length()?;
    let bytes = reader.take(len)?;
    let expected = Suite::from_u16(suite).map(Suite::signature_len);
    if expected.is_some_and(|expected| expected != len) {
        return Err(Error::SignatureLength);
    }
    Ok(Signature {
        suite,
        key_id,
        bytes,
    })
}

impl<'a, T: Root> Envelope<'a, T> {
    /// The signatures, sorted by key identifier.
    pub fn signatures(&self) -> impl Iterator<Item = Signature<'a>> + '_ {
        self.signatures.iter().flatten().copied()
    }

    /// The document, once at least `threshold` of `signers` signed it and its
    /// root record is one this code reads.
    pub fn signed(
        &self,
        signers: &Signers<'_, '_>,
        threshold: NonZeroUsize,
    ) -> Result<Document<'a, T>, Error> {
        if self.signed_by(signers) < threshold.get() {
            return Err(Error::Unsigned);
        }
        self.document.read()?;
        Ok(self.document)
    }

    /// The document whoever wrote it, for one that names the keys it must be
    /// signed with.
    #[must_use]
    pub const fn unverified(&self) -> Document<'a, T> {
        self.document
    }

    /// How many of `signers` signed the envelope. A signature counts only
    /// for the key its identifier names, in that key's own suite, and since
    /// no two signers share an algorithm's key, one signer counts once.
    fn signed_by(&self, signers: &Signers<'_, '_>) -> usize {
        let identity = self.document.identity();
        signers
            .keys()
            .iter()
            .filter(|key| self.verifies(key, &identity))
            .count()
    }

    fn verifies(&self, key: &PublicKey<'_>, identity: &[u8; IDENTITY]) -> bool {
        let id = key.id();
        let Some(signature) = self.signatures().find(|signature| *signature.key_id == id) else {
            return false;
        };
        let mut buffer = [0; MAX_MESSAGE];
        signature.suite == key.suite() as u16
            && message(T::KIND, &id, identity, &mut buffer)
                .is_ok_and(|message| key.verify(message, signature.bytes))
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], Error> {
        let (head, rest) = self.bytes.split_at_checked(len).ok_or(Error::Short)?;
        self.bytes = rest;
        Ok(head)
    }

    fn number(&mut self, len: usize) -> Result<Fields<'a>, Error> {
        self.take(len).map(Fields::new)
    }

    fn u8(&mut self) -> Result<u8, Error> {
        self.number(1)?.u8(0).ok_or(Error::Short)
    }

    fn u16(&mut self) -> Result<u16, Error> {
        self.number(2)?.u16_le(0).ok_or(Error::Short)
    }

    fn u32(&mut self) -> Result<u32, Error> {
        self.number(4)?.u32_le(0).ok_or(Error::Short)
    }

    /// A length, which the caller checks against its own maximum.
    fn length(&mut self) -> Result<usize, Error> {
        usize::try_from(self.u32()?).map_err(|_| Error::Long)
    }
}

struct Writer<'a> {
    out: &'a mut [u8],
    len: usize,
}

impl Writer<'_> {
    fn put(&mut self, data: &[u8]) -> Result<(), Error> {
        let end = self.len.checked_add(data.len()).ok_or(Error::Full)?;
        self.out
            .get_mut(self.len..end)
            .ok_or(Error::Full)?
            .copy_from_slice(data);
        self.len = end;
        Ok(())
    }

    fn length(&mut self, len: usize) -> Result<(), Error> {
        let len = u32::try_from(len).map_err(|_| Error::Long)?;
        self.put(&len.to_le_bytes())
    }
}

#[cfg(test)]
mod tests;
