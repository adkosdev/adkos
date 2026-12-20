//! `adkos-signed-1`: the one envelope of every signed document that the base
//! reads after boot (packages, profiles, the roles of a store's index, key
//! lineage, advisories and scripts), as `docs/capsules.md` (Signed
//! documents) specifies it.
//!
//! An envelope is a root record of at most 4080 bytes followed by one to
//! eight signatures, sorted by key identifier. Each signature covers
//! `domain ‖ 0x00 ‖ root`, where the domain is the document's [`Kind`], so a
//! signature never counts for another kind. [`open`] checks only the layout;
//! [`Envelope::signed_by`] says how many of the [`Signers`] a policy names
//! signed it.
//!
//! Attack: `fuzz signed_envelope`
#![no_std]
#![forbid(unsafe_code)]

mod key;

use adkos_bytes::Fields;

pub use key::{KEY_ID, PublicKey, Signers, Suite};

/// The first bytes of every envelope.
pub const MAGIC: &[u8; 14] = b"adkos-signed-1";
/// The largest envelope: eight signatures of the largest suite fit.
pub const MAX_ENVELOPE: usize = 192 * 1024;
/// The largest root record, one wire body (`adkos_wire::MAX_BODY`).
pub const MAX_ROOT: usize = 4080;
/// The longest domain of a [`Kind`], with its 0.
const MAX_DOMAIN: usize = 24;
/// Bytes that hold any signed message: a domain and a root record.
const MESSAGE_BYTES: usize = MAX_DOMAIN + MAX_ROOT;
/// The most signatures an envelope carries.
pub const MAX_SIGNATURES: usize = 8;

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

/// An envelope whose layout is valid; nothing about its signatures is
/// known until [`Envelope::signed_by`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Envelope<'a> {
    pub kind: Kind,
    /// The root record, to decode at the level it states.
    pub root: &'a [u8],
    signatures: [Option<Signature<'a>>; MAX_SIGNATURES],
}

/// Reads an envelope of the `expected` kind and checks its layout.
pub fn open(bytes: &[u8], expected: Kind) -> Result<Envelope<'_>, Error> {
    if bytes.len() > MAX_ENVELOPE {
        return Err(Error::Long);
    }
    let mut reader = Reader { bytes };
    if reader.take(MAGIC.len())? != MAGIC {
        return Err(Error::Magic);
    }
    let kind = Kind::from_u16(reader.u16()?).ok_or(Error::UnknownKind)?;
    if kind != expected {
        return Err(Error::WrongKind);
    }
    let root_len = reader.u32()?;
    if root_len > MAX_ROOT {
        return Err(Error::Long);
    }
    let root = reader.take(root_len)?;
    let signatures = signatures(&mut reader)?;
    if !reader.bytes.is_empty() {
        return Err(Error::Trailing);
    }
    Ok(Envelope {
        kind,
        root,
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
    let len = reader.u32()?;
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

impl<'a> Envelope<'a> {
    /// The signatures, sorted by key identifier.
    pub fn signatures(&self) -> impl Iterator<Item = Signature<'a>> + '_ {
        self.signatures.iter().flatten().copied()
    }

    /// The document's identity: the SHA-512 of its domain and root. The
    /// envelope's own hash is not one, since signatures differ each time.
    #[must_use]
    pub fn identity(&self) -> [u8; 64] {
        let mut hash = adkos_sign::Sha512::default();
        hash.update(self.kind.domain());
        hash.update(self.root);
        hash.finish()
    }

    /// How many of `signers` signed the envelope. A signature counts only
    /// for the key its identifier names, in that key's own suite, and since
    /// no two signers share an algorithm's key, one signer counts once.
    #[must_use]
    pub fn signed_by(&self, signers: &Signers<'_, '_>) -> usize {
        signers
            .keys()
            .iter()
            .filter(|key| self.verifies(key))
            .count()
    }

    fn verifies(&self, key: &PublicKey<'_>) -> bool {
        let id = key.id();
        self.signatures()
            .find(|signature| *signature.key_id == id)
            .is_some_and(|signature| {
                signature.suite == key.suite() as u16
                    && key.verify(self.kind, self.root, signature.bytes)
            })
    }
}

/// Writes the envelope of `root` with `signatures`, sorting the slice
/// itself by key identifier as the envelope lists them; returns the bytes
/// written.
pub fn seal(
    kind: Kind,
    root: &[u8],
    signatures: &mut [Signature<'_>],
    out: &mut [u8],
) -> Result<usize, Error> {
    if signatures.is_empty() || signatures.len() > MAX_SIGNATURES {
        return Err(Error::Count);
    }
    if root.len() > MAX_ROOT {
        return Err(Error::Long);
    }
    signatures.sort_unstable_by_key(|signature| *signature.key_id);
    let mut writer = Writer { out, len: 0 };
    writer.put(MAGIC)?;
    writer.put(&(kind as u16).to_le_bytes())?;
    writer.length(root.len())?;
    writer.put(root)?;
    writer.put(&[u8::try_from(signatures.len()).map_err(|_| Error::Count)?])?;
    for signature in signatures.iter() {
        writer.put(&signature.suite.to_le_bytes())?;
        writer.put(signature.key_id)?;
        writer.length(signature.bytes.len())?;
        writer.put(signature.bytes)?;
    }
    let len = writer.len;
    open(out.get(..len).ok_or(Error::Full)?, kind)?;
    Ok(len)
}

/// The message a signature of `kind` over `root` covers, written into
/// `buffer`.
pub fn message<'b>(kind: Kind, root: &[u8], buffer: &'b mut [u8]) -> Result<&'b [u8], Error> {
    let domain = kind.domain();
    let len = domain.len().checked_add(root.len()).ok_or(Error::Full)?;
    let message = buffer.get_mut(..len).ok_or(Error::Full)?;
    let (head, tail) = message.split_at_mut(domain.len());
    head.copy_from_slice(domain);
    tail.copy_from_slice(root);
    Ok(message)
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

    /// A length, which the caller checks against its own maximum.
    fn u32(&mut self) -> Result<usize, Error> {
        let value = self.number(4)?.u32_le(0).ok_or(Error::Short)?;
        usize::try_from(value).map_err(|_| Error::Long)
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
