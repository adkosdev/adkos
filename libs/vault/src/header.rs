//! The header of the final volume, format `adkos-crypt5`, as
//! [the final volume](../../../docs/volume.md#the-header) lays it out: two
//! copies at the start of the partition, each with a generation, the slots
//! and records, a MAC under the volume key and a checksum.
//!
//! Nothing read from a copy is trusted before [`Copies::prove`]: until then
//! it only helps to choose what to ask for.
//!
//! Crypto: wraps adkos-crypto
//!
//! Attack: `fuzz volume_header`, `mutants libs/vault/src/*.rs`,
//! `libs/vault/src/header/props.rs::a_cut_replacement_leaves_the_old_header_or_the_new_one`

pub mod disk;
pub mod lockout;
mod records;
pub mod release;
mod slots;
mod unlock;

#[cfg(test)]
mod props;
#[cfg(test)]
mod tests;

use alloc::vec::Vec;

use adkos_bytes::Fields;
use adkos_crypto::{Secret, Xts, derive, hmac, same_bytes, sha384};
use adkos_fs::v7::crypt::Keys;
use adkos_fs::v7::volume::Identity;

use crate::Key;
pub use records::{Kind, MAX_TPM_SLOTS, Record, ReleaseSeen, TpmProfile};
pub use slots::{
    COST_CEILING, COST_FLOOR, Factor, MAX_TRIES, NewSlot, Password, SECRET, SLOT_RANDOM, Sealed,
    Secret32, Slot, hint, phrase_secret,
};
pub use unlock::NO_ACCOUNT;

const MAGIC: &[u8; 16] = b"adkos-crypt5\0\0\0\0";
/// The bytes of one copy of the header; the second follows the first.
pub const COPY: usize = 1 << 20;
/// Where the file system starts in the partition.
pub const FILE_SYSTEM: u64 = 2 << 20;
/// The end of a copy, reserved and never read.
const COPY_RESERVED: usize = BLOCK as usize;
/// The most bytes a header takes, its checksum included.
pub const MAX_HEADER: usize = COPY - COPY_RESERVED;
const BLOCK: u16 = 4096;
/// The bytes of a block of the file system.
const FILE_SYSTEM_BLOCK: u64 = adkos_fs::v7::BLOCK as u64;
const MAC: usize = 64;
const CHECKSUM: usize = 48;
/// The bytes before the slots and records.
const FIXED: usize = 128;
/// The reserved bytes of the fixed part, at these offsets.
const RESERVED: [(usize, usize); 2] = [(31, 1), (104, 24)];
const MAC_LABEL: &[u8] = b"adkos-crypt5 header\0";
const SECURE_BOOT_LABEL: &[u8] = b"adkos-crypt5 secure boot\0";
const STAGING_LABEL: &[u8] = b"adkos-crypt5 staging\0";
const REVOCATION_LABEL: &[u8] = b"adkos-crypt5 revocation\0";
const DATA_LABEL: &[u8] = b"adkos-crypt5 data\0";
const TAG_LABEL: &[u8] = b"adkos-crypt5 tag\0";
const SUPERBLOCK_LABEL: &[u8] = b"adkos-crypt5 super\0";
const DIGEST_LABEL: &[u8] = b"adkos-crypt5 digest\0";
const LOG_LABEL: &[u8] = b"adkos-crypt5 log\0";

/// The data cipher and tag MAC of a volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum Suite {
    /// AES-256-XTS with keyed BLAKE2b-256.
    AesXts = 1,
}

/// Whether a volume is ready for use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum State {
    Ready = 0,
    /// The first setup has not finished: the volume holds no data yet.
    BeingMade = 1,
}

/// Why a disk's header is not used. Nothing here is authenticated: whoever
/// can write the disk chooses the reason, so it proves nothing, not even that
/// a later release wrote the header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// Neither copy is whole.
    NoHeader,
    /// It needs something this release does not know: a cipher suite, or a
    /// slot or record marked as required.
    Unsupported,
    /// It is whole but breaks a rule of the format or does not fit the
    /// partition.
    Invalid,
}

/// Everything a header says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    generation: u64,
    pub suite: Suite,
    pub state: State,
    pub volume: [u8; 32],
    /// The length of the file system in bytes, a whole number of blocks.
    pub file_system_len: u64,
    pub key_generation: u32,
    /// The id the next slot takes; ids are never used twice.
    next_slot: u32,
    pub records: Vec<Record>,
}

/// A copy whose values follow the format, not yet proved by its MAC.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Unproven<'a> {
    /// The copy's place on the disk: 0 or 1.
    index: usize,
    header: Header,
    /// Its bytes on the disk, from the magic to the checksum.
    stored: &'a [u8],
    signed: &'a [u8],
    mac: &'a [u8],
}

/// What a header says before its MAC is checked: use it only to choose what
/// to ask for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Claims<'a>(&'a Header);

impl<'a> Claims<'a> {
    #[must_use]
    pub const fn state(&self) -> State {
        self.0.state
    }

    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.0.generation
    }

    #[must_use]
    pub fn records(&self) -> &'a [Record] {
        &self.0.records
    }

    /// [`Header::record`], as the header claims it.
    #[must_use]
    pub fn record(&self, kind: Kind) -> Option<&'a [u8]> {
        self.0.record(kind, 0)
    }

    /// [`Header::keyboard`], as the header claims it.
    #[must_use]
    pub fn keyboard(&self) -> u16 {
        self.0.keyboard()
    }

    /// [`Header::tpm_profile`], as the header claims it.
    #[must_use]
    pub fn tpm_profile(&self) -> Option<TpmProfile> {
        self.0.tpm_profile()
    }

    /// [`Header::slots`], to open one: only the key it gives proves the
    /// header.
    #[must_use]
    pub fn slots(&self, kind: Kind) -> Vec<Slot> {
        self.0.slots(kind)
    }

    /// [`Header::password_slots`], to open one.
    #[must_use]
    pub fn password_slots(&self, hint: u16) -> Vec<Slot> {
        self.0.password_slots(hint)
    }
}

/// A header whose MAC checks under the volume key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Proved<'a> {
    place: usize,
    header: &'a Header,
    stored: &'a [u8],
    /// Whether the other copy holds the same bytes.
    is_mirrored: bool,
}

impl<'a> Proved<'a> {
    #[must_use]
    pub const fn header(&self) -> &'a Header {
        self.header
    }

    /// The copy to write over, 0 or 1, and its bytes, so that both hold this
    /// header and nothing it removed stays on the disk; `None` when they
    /// already do.
    #[must_use]
    pub fn repair(&self) -> Option<(usize, &'a [u8])> {
        (!self.is_mirrored).then_some((self.other_place(), self.stored))
    }

    /// What replaces this header by `changed`: the copy to write over, 0 or
    /// 1, and its bytes at the next generation. `None` at the last
    /// generation, when `changed` could use a slot id twice, or when it
    /// breaks a rule of the format or does not fit.
    #[must_use]
    pub fn replace(&self, changed: &Header, key: &Key) -> Option<(usize, Vec<u8>)> {
        if changed.next_slot < self.header.next_slot {
            return None;
        }
        let next = Header {
            generation: self.header.generation.checked_add(1)?,
            ..changed.clone()
        };
        Some((self.other_place(), next.encode(key)?))
    }

    fn other_place(&self) -> usize {
        usize::from(self.place == 0)
    }
}

/// The copies of a disk's header, the newest first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Copies<'a> {
    newest: Unproven<'a>,
    other: Option<Unproven<'a>>,
}

/// The bytes to read of a copy that begins with `start`, at least its first
/// 28 bytes, or `None` when it does not begin like a header.
#[must_use]
pub fn stored_len(start: &[u8]) -> Option<usize> {
    let fields = Fields::new(start);
    if fields.bytes(0, MAGIC.len())? != MAGIC {
        return None;
    }
    let signed = usize::try_from(fields.u32_le(24)?).ok()?;
    let len = signed.checked_add(CHECKSUM)?;
    (signed >= FIXED + MAC && len <= MAX_HEADER).then_some(len)
}

/// The stored bytes and the generation of a whole copy.
fn whole(copy: &[u8]) -> Option<(&[u8], u64)> {
    let stored = copy.get(..stored_len(copy)?)?;
    let (body, checksum) = stored.split_last_chunk::<CHECKSUM>()?;
    let generation = Fields::new(body).u64_le(16)?;
    (sha384(body) == *checksum).then_some((stored, generation))
}

/// Reads the two copies, each from its first byte, of a partition of
/// `partition` bytes. The newest whole copy decides: when this release
/// refuses it, an older one is not used in its place.
///
/// # Errors
///
/// Why the newest copy is refused, or that there is none.
pub fn read(copies: [&[u8]; 2], partition: u64) -> Result<Copies<'_>, Refused> {
    let [first, second] = copies.map(whole);
    let first = first.map(|(stored, generation)| (0, stored, generation));
    let second = second.map(|(stored, generation)| (1, stored, generation));
    let (newest, other) = match (first, second) {
        (Some(one), Some(two)) if two.2 > one.2 => (two, Some(one)),
        (Some(one), two) => (one, two),
        (None, Some(two)) => (two, None),
        (None, None) => return Err(Refused::NoHeader),
    };
    Ok(Copies {
        newest: Unproven::parse(newest.0, newest.1, partition)?,
        other: other.and_then(|(index, stored, _)| Unproven::parse(index, stored, partition).ok()),
    })
}

impl Copies<'_> {
    /// What the newest copy says.
    #[must_use]
    pub const fn claims(&self) -> Claims<'_> {
        Claims(&self.newest.header)
    }

    /// [`Copies::prove`], for a volume whose setup has finished.
    #[must_use]
    pub fn prove_ready(&self, key: &Key) -> Option<Proved<'_>> {
        self.prove(key)
            .filter(|proved| proved.header.state == State::Ready)
    }

    /// The newest copy whose MAC checks under the volume `key`.
    #[must_use]
    pub fn prove(&self, key: &Key) -> Option<Proved<'_>> {
        let copies = || {
            [Some(&self.newest), self.other.as_ref()]
                .into_iter()
                .flatten()
        };
        let genuine = copies().find(|copy| copy.checks(key))?;
        Some(Proved {
            place: genuine.index,
            header: &genuine.header,
            stored: genuine.stored,
            is_mirrored: copies()
                .any(|copy| copy.index != genuine.index && copy.stored == genuine.stored),
        })
    }
}

impl<'a> Unproven<'a> {
    fn parse(index: usize, stored: &'a [u8], partition: u64) -> Result<Self, Refused> {
        let (signed, mac) = stored
            .split_last_chunk::<CHECKSUM>()
            .and_then(|(body, _)| body.split_last_chunk::<MAC>())
            .ok_or(Refused::Invalid)?;
        Ok(Self {
            index,
            header: Header::parse(signed, partition)?,
            stored,
            signed,
            mac,
        })
    }

    fn checks(&self, key: &Key) -> bool {
        same_bytes(&self.header.mac(key, self.signed), self.mac)
    }
}

impl Header {
    /// The header of a volume being made, with no slot yet.
    #[must_use]
    pub const fn new(suite: Suite, volume: [u8; 32], file_system_len: u64) -> Self {
        Self {
            generation: 1,
            suite,
            state: State::BeingMade,
            volume,
            file_system_len,
            key_generation: 0,
            next_slot: 1,
            records: Vec::new(),
        }
    }

    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Reads the bytes the MAC covers.
    fn parse(signed: &[u8], partition: u64) -> Result<Self, Refused> {
        let fields = Fields::new(signed);
        if fields.u16_le(28) != Some(Suite::AesXts as u16) {
            return Err(Refused::Unsupported);
        }
        let header = Self::values(&fields).ok_or(Refused::Invalid)?;
        let end = FILE_SYSTEM.checked_add(header.file_system_len);
        let fits = end.is_some_and(|end| end <= partition);
        if !fits {
            return Err(Refused::Invalid);
        }
        records::check(&header.records, header.next_slot)?;
        Ok(header)
    }

    fn values(fields: &Fields<'_>) -> Option<Self> {
        let reserved_are_zero = RESERVED.iter().all(|&(at, len)| {
            fields
                .bytes(at, len)
                .is_some_and(|bytes| bytes.iter().all(|byte| *byte == 0))
        });
        let layout = (fields.u64_le(64)?, fields.u64_le(72)?, fields.u32_le(88)?);
        let file_system_len = fields.u64_le(80)?;
        let known = reserved_are_zero
            && layout == (COPY as u64, FILE_SYSTEM, u32::from(BLOCK))
            && file_system_len != 0
            && file_system_len.is_multiple_of(u64::from(BLOCK));
        if !known {
            return None;
        }
        Some(Self {
            generation: fields.u64_le(16)?,
            suite: Suite::AesXts,
            state: match fields.u8(30)? {
                0 => State::Ready,
                1 => State::BeingMade,
                _ => return None,
            },
            volume: fields.array(32)?,
            file_system_len,
            key_generation: fields.u32_le(96)?,
            next_slot: fields.u32_le(100)?,
            records: records::parse(&fields.rest(FIXED)?, fields.u32_le(92)?)?,
        })
    }

    /// The first header of a new volume, at generation 1, to write once both
    /// copies start with zeros; later ones come from [`Proved::replace`].
    /// `None` when it breaks a rule of the format or does not fit.
    #[must_use]
    pub fn encode_first(&self, key: &Key) -> Option<Vec<u8>> {
        let first = Self {
            generation: 1,
            ..self.clone()
        };
        first.encode(key)
    }

    /// The bytes to store at the start of a copy, authenticated under the
    /// volume `key`. The writer fills the rest of the copy with zeros, so
    /// nothing of a longer header stays behind.
    fn encode(&self, key: &Key) -> Option<Vec<u8>> {
        let records = records::encode(&self.records)?;
        let signed = FIXED.checked_add(records.len())?;
        let len = signed.checked_add(MAC)?;
        if len.checked_add(CHECKSUM)? > MAX_HEADER {
            return None;
        }
        let count = u32::try_from(self.records.len()).ok()?;
        let mut bytes = Vec::from(&MAGIC[..]);
        bytes.extend_from_slice(&self.generation.to_le_bytes());
        bytes.extend_from_slice(&u32::try_from(len).ok()?.to_le_bytes());
        bytes.extend_from_slice(&(self.suite as u16).to_le_bytes());
        bytes.extend_from_slice(&[self.state as u8, 0]);
        bytes.extend_from_slice(&self.volume);
        bytes.extend_from_slice(&(COPY as u64).to_le_bytes());
        bytes.extend_from_slice(&FILE_SYSTEM.to_le_bytes());
        bytes.extend_from_slice(&self.file_system_len.to_le_bytes());
        bytes.extend_from_slice(&u32::from(BLOCK).to_le_bytes());
        bytes.extend_from_slice(&count.to_le_bytes());
        bytes.extend_from_slice(&self.key_generation.to_le_bytes());
        bytes.extend_from_slice(&self.next_slot.to_le_bytes());
        bytes.resize(FIXED, 0);
        bytes.extend_from_slice(&records);
        Self::parse(&bytes, u64::MAX).ok()?;
        let mac = self.mac(key, &bytes);
        bytes.extend_from_slice(&mac);
        let checksum = sha384(&bytes);
        bytes.extend_from_slice(&checksum);
        Some(bytes)
    }

    /// Adds a slot of `kind` holding `body` under an id never used before,
    /// which it answers; `None` when `kind` is no slot or the ids ran out.
    fn add_slot(&mut self, kind: Kind, body: Vec<u8>) -> Option<u32> {
        let id = self.next_slot;
        let next = id.checked_add(1)?;
        if !kind.is_slot() {
            return None;
        }
        self.records.push(Record::new(kind, id, body));
        self.next_slot = next;
        Some(id)
    }

    /// Removes slot `id` and the record of its auth value; returns whether
    /// it was there. A slot this release does not know stays, with its record.
    pub fn remove_slot(&mut self, id: u32) -> bool {
        let is_the_slot =
            |record: &Record| record.id == id && record.known().is_some_and(Kind::is_slot);
        if !self.records.iter().any(is_the_slot) {
            return false;
        }
        self.records.retain(|record| {
            let is_its_auth = record.id == id && record.known() == Some(Kind::SlotAuth);
            !is_the_slot(record) && !is_its_auth
        });
        true
    }

    /// The highest release that opened the volume, if it is recorded.
    #[must_use]
    pub fn release_seen(&self) -> Option<ReleaseSeen> {
        self.record(Kind::ReleaseSeen, 0)
            .and_then(ReleaseSeen::decode)
    }

    /// How the header's objects are sealed and which slots are revoked, once
    /// a TPM seals any.
    #[must_use]
    pub fn tpm_profile(&self) -> Option<TpmProfile> {
        self.record(Kind::TpmProfile, 0)
            .and_then(TpmProfile::decode)
    }

    /// The body of the record of `kind` about slot `id`, or 0 for the
    /// volume.
    #[must_use]
    pub fn record(&self, kind: Kind, id: u32) -> Option<&[u8]> {
        self.records
            .iter()
            .find(|record| record.known() == Some(kind) && record.id == id)
            .map(|record| &record.body[..])
    }

    /// Writes `body` as the only record of `kind` about slot `id`; returns
    /// whether `kind` is a record.
    pub fn set_record(&mut self, kind: Kind, id: u32, body: Vec<u8>) -> bool {
        if kind.is_slot() {
            return false;
        }
        let stored = self
            .records
            .iter_mut()
            .find(|record| record.known() == Some(kind) && record.id == id);
        match stored {
            Some(record) => record.body = body,
            None => self.records.push(Record::new(kind, id, body)),
        }
        true
    }

    /// The number of the keyboard layout the header records, or 0 for none.
    #[must_use]
    pub fn keyboard(&self) -> u16 {
        self.record(Kind::Keyboard, 0)
            .and_then(records::keyboard)
            .unwrap_or_default()
    }

    /// Records the keyboard layout `number`, unless it is 0; returns whether
    /// that changes the header.
    pub fn set_keyboard(&mut self, number: u16) -> bool {
        number != 0
            && number != self.keyboard()
            && self.set_record(Kind::Keyboard, 0, Vec::from(number.to_le_bytes()))
    }

    /// Removes the record of `kind` about the volume, if it holds one.
    pub fn remove_record(&mut self, kind: Kind) {
        self.records
            .retain(|record| kind.is_slot() || record.known() != Some(kind) || record.id != 0);
    }

    fn mac(&self, key: &Key, signed: &[u8]) -> [u8; MAC] {
        hmac(self.subkey(key, MAC_LABEL).expose(), &[signed])
    }

    /// The bytes of this finished header of a new volume, which replace the
    /// `first` ones, of the volume while it was being made.
    #[must_use]
    pub fn finish(&self, first: &[u8], partition: u64, key: &Key) -> Option<Vec<u8>> {
        let begun = read([&[], first], partition).ok()?;
        begun.prove(key)?.replace(self, key).map(|(_, bytes)| bytes)
    }

    /// Whether `other` says the same, at any generation.
    #[must_use]
    pub fn says_the_same(&self, other: &Self) -> bool {
        let generation = other.generation;
        Self {
            generation,
            ..self.clone()
        } == *other
    }

    /// The auth value of the machine's Secure Boot key, from the volume `key`.
    #[must_use]
    pub fn secure_boot_auth(&self, key: &Key) -> Secret32 {
        slots::first_half(&self.subkey(key, SECURE_BOOT_LABEL))
    }

    /// The key that authenticates the staging partition, from the volume
    /// `key`: that partition lies outside the volume, so only whoever opened
    /// the volume can stage what a later boot trusts.
    #[must_use]
    pub fn staging_key(&self, key: &Key) -> Secret<Key> {
        self.subkey(key, STAGING_LABEL)
    }

    /// What sets the TPM's revocation index of `number` apart from those of
    /// other volumes and numbers. It is no secret.
    #[must_use]
    pub fn revocation_reference(&self, number: u32) -> [u8; 32] {
        let info = [REVOCATION_LABEL, &number.to_le_bytes()].concat();
        *slots::first_half(&Secret::new(derive(&self.volume, &[], &info))).expose()
    }

    /// The keys of the file system, from the volume `key`, and what its
    /// superblock must say
    /// ([the cipher suite](../../../docs/volume.md#the-cipher-suite)).
    #[must_use]
    pub fn file_system(&self, key: &Key) -> (Keys, Identity) {
        let short = |label| slots::first_half(&self.subkey(key, label));
        let keys = Keys {
            data: Xts::new(self.subkey(key, DATA_LABEL).expose()),
            tag: short(TAG_LABEL),
            superblock: short(SUPERBLOCK_LABEL),
            digest: short(DIGEST_LABEL),
            log: short(LOG_LABEL),
        };
        let identity = Identity {
            suite: self.suite as u16,
            volume: self.volume,
            available: self.file_system_len / FILE_SYSTEM_BLOCK,
        };
        (keys, identity)
    }

    /// The key of the volume for one use: `label` ends in a NUL. The suite
    /// and the volume id are part of it, so a changed suite number gives
    /// wrong keys instead of a weaker cipher.
    fn subkey(&self, key: &Key, label: &[u8]) -> Secret<Key> {
        let suite = (self.suite as u16).to_le_bytes();
        Secret::new(derive(key, &[], &[label, &suite, &self.volume].concat()))
    }
}
