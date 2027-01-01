//! The slots and records of a header
//! ([the final volume](../../../../docs/volume.md#slots-and-records)): a
//! 16-byte head and a body each. One this release does not know is kept as it
//! is, unless it is marked as required.
//!
//! Attack: `fuzz volume_header`, `mutants libs/vault/src/header/records.rs`

use alloc::vec::Vec;

use adkos_bytes::Fields;

use super::{Refused, slots};

const HEAD: usize = 16;
pub(super) const VERSION: u16 = 1;
/// The flag of a slot or record a release that does not know it must not
/// skip.
const REQUIRED: u16 = 1;
/// The slots with the TPM a header holds at once, so that all of them fit in
/// one revocation index with room for changes.
pub const MAX_TPM_SLOTS: usize = 48;

/// What a slot wraps the volume key under, or what a record keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u16)]
pub enum Kind {
    TpmPassword = 1,
    Password = 2,
    Recovery = 3,
    TpmNetwork = 4,
    Escrow = 5,
    /// The boot the secrets were sealed to.
    Boot = 6,
    /// The name of the key that writes the TPM's indexes.
    Writer = 7,
    /// The mode the machine was installed in.
    Mode = 8,
    /// The blob of the key [`Kind::Writer`] names.
    WriterKey = 9,
    /// The auth value of a TPM slot, to seal it again.
    SlotAuth = 10,
    /// The TPM's lockout auth.
    LockoutAuth = 11,
    /// The TPM profile and the revocation index.
    TpmProfile = 12,
    /// The highest release that opened the volume.
    ReleaseSeen = 13,
    /// The device phrase, which wraps the machine secret.
    Phrase = 14,
    /// The number of the keyboard layout the owner types secrets with.
    Keyboard = 15,
}

impl Kind {
    const ALL: [Self; 15] = [
        Self::TpmPassword,
        Self::Password,
        Self::Recovery,
        Self::TpmNetwork,
        Self::Escrow,
        Self::Boot,
        Self::Writer,
        Self::Mode,
        Self::WriterKey,
        Self::SlotAuth,
        Self::LockoutAuth,
        Self::TpmProfile,
        Self::ReleaseSeen,
        Self::Phrase,
        Self::Keyboard,
    ];

    /// Whether this is a slot, with an id of its own, and not a record.
    #[must_use]
    pub const fn is_slot(self) -> bool {
        matches!(
            self,
            Self::TpmPassword
                | Self::Password
                | Self::Recovery
                | Self::TpmNetwork
                | Self::Escrow
                | Self::Phrase
        )
    }

    pub(super) const fn uses_password(self) -> bool {
        matches!(self, Self::TpmPassword | Self::Password)
    }

    /// Whether the slot names a server's or an organization's key.
    pub(super) const fn has_recipient(self) -> bool {
        matches!(self, Self::TpmNetwork | Self::Escrow)
    }

    pub(super) const fn uses_tpm(self) -> bool {
        matches!(self, Self::TpmPassword | Self::TpmNetwork)
    }
}

/// A slot or record as stored, of a kind this release may not know.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub kind: u16,
    pub version: u16,
    pub flags: u16,
    pub group: u8,
    pub threshold: u8,
    pub id: u32,
    pub body: Vec<u8>,
}

impl Record {
    pub(super) const fn new(kind: Kind, id: u32, body: Vec<u8>) -> Self {
        Self {
            kind: kind as u16,
            version: VERSION,
            flags: 0,
            group: 0,
            threshold: 0,
            id,
            body,
        }
    }

    /// Whether it is a slot with the TPM, in any version.
    fn uses_tpm(&self) -> bool {
        [Kind::TpmPassword, Kind::TpmNetwork]
            .into_iter()
            .any(|kind| kind as u16 == self.kind)
    }

    /// Its kind, when this release knows it in this version.
    #[must_use]
    pub fn known(&self) -> Option<Kind> {
        Kind::ALL
            .into_iter()
            .find(|kind| self.version == VERSION && *kind as u16 == self.kind)
    }

    /// Whether a slot or record this release knows sets a field no release
    /// uses yet or does not hold what its kind says.
    fn is_malformed(&self) -> bool {
        self.known().is_some_and(|kind| {
            self.flags & !REQUIRED != 0
                || self.group != 0
                || self.threshold != 0
                || !holds(kind, &self.body)
        })
    }
}

/// Whether `body` is what a slot or record of `kind` holds.
fn holds(kind: Kind, body: &[u8]) -> bool {
    match kind {
        Kind::ReleaseSeen => ReleaseSeen::decode(body).is_some(),
        Kind::TpmProfile => TpmProfile::decode(body).is_some(),
        Kind::SlotAuth | Kind::LockoutAuth => slots::is_kept(body),
        Kind::Keyboard => keyboard(body).is_some(),
        Kind::Boot | Kind::Writer | Kind::Mode | Kind::WriterKey => true,
        slot => slots::Body::decode(slot, body).is_some(),
    }
}

/// The number of a keyboard layout that `body` holds.
pub(super) fn keyboard(body: &[u8]) -> Option<u16> {
    let number = Fields::new(body).u16_le(0)?;
    (body.len() == 2).then_some(number)
}

/// The `count` slots and records that fill `area` exactly.
pub(super) fn parse(area: &Fields<'_>, count: u32) -> Option<Vec<Record>> {
    let mut records = Vec::new();
    let mut at = 0;
    while at < area.len() {
        let head = Fields::new(area.bytes(at, HEAD)?);
        let start = at.checked_add(HEAD)?;
        let len = usize::try_from(head.u32_le(8)?).ok()?;
        records.push(Record {
            kind: head.u16_le(0)?,
            version: head.u16_le(2)?,
            flags: head.u16_le(4)?,
            group: head.u8(6)?,
            threshold: head.u8(7)?,
            id: head.u32_le(12)?,
            body: Vec::from(area.bytes(start, len)?),
        });
        at = start.checked_add(len)?;
    }
    (u32::try_from(records.len()) == Ok(count)).then_some(records)
}

pub(super) fn encode(records: &[Record]) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    for record in records {
        bytes.extend_from_slice(&record.kind.to_le_bytes());
        bytes.extend_from_slice(&record.version.to_le_bytes());
        bytes.extend_from_slice(&record.flags.to_le_bytes());
        bytes.extend_from_slice(&[record.group, record.threshold]);
        bytes.extend_from_slice(&u32::try_from(record.body.len()).ok()?.to_le_bytes());
        bytes.extend_from_slice(&record.id.to_le_bytes());
        bytes.extend_from_slice(&record.body);
    }
    Some(bytes)
}

/// Checks what the slots and records say against each other. The auth value of
/// a slot is about one with the TPM, or one this release does not know.
pub(super) fn check(records: &[Record], next_slot: u32) -> Result<(), Refused> {
    let mut ids = Vec::new();
    let mut sealed = Vec::new();
    let mut unknown = Vec::new();
    let mut others = Vec::new();
    let mut bits = Vec::new();
    for record in records {
        match record.known() {
            None if record.flags & REQUIRED != 0 => return Err(Refused::Unsupported),
            None => unknown.push(record.id),
            Some(kind) if kind.is_slot() => {
                ids.push(record.id);
                if kind.uses_tpm() {
                    sealed.push(record.id);
                }
                let body = slots::Body::decode(kind, &record.body);
                bits.extend(body.and_then(|body| body.revocation_bit()));
            }
            Some(kind) => others.push((kind, record.id)),
        }
    }
    ids.sort_unstable();
    sealed.sort_unstable();
    unknown.sort_unstable();
    others.sort_unstable();
    bits.sort_unstable();
    let has_auth = |id: &u32| {
        *id != 0 && (sealed.binary_search(id).is_ok() || unknown.binary_search(id).is_ok())
    };
    let with_tpm = records.iter().filter(|record| record.uses_tpm()).count();
    let valid = records.iter().all(|record| record.id < next_slot)
        && !records.iter().any(Record::is_malformed)
        && next_slot != 0
        && ids.first() != Some(&0)
        && others.iter().all(|(kind, id)| match kind {
            Kind::SlotAuth => has_auth(id),
            _ => *id == 0,
        })
        && !has_repeats(&ids)
        && !has_repeats(&others)
        && !has_repeats(&bits)
        && with_tpm <= MAX_TPM_SLOTS;
    if valid { Ok(()) } else { Err(Refused::Invalid) }
}

/// Whether two neighbours of `sorted` are the same.
fn has_repeats<T: PartialEq>(sorted: &[T]) -> bool {
    sorted.windows(2).any(|pair| pair.first() == pair.last())
}

/// The highest release that opened the volume, and how far the TPM's release
/// index followed it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReleaseSeen {
    /// The key list version and the security floor of that release.
    pub key_list: u64,
    pub floor: u64,
    /// The values the TPM's index was last proved to hold.
    pub index_key_list: u64,
    pub index_floor: u64,
    /// The raises of the index that failed in a row.
    pub failed_raises: u32,
}

impl ReleaseSeen {
    const LEN: usize = 40;

    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        [
            &self.key_list.to_le_bytes()[..],
            &self.floor.to_le_bytes(),
            &self.index_key_list.to_le_bytes(),
            &self.index_floor.to_le_bytes(),
            &self.failed_raises.to_le_bytes(),
            &[0; 4],
        ]
        .concat()
    }

    pub(super) fn decode(body: &[u8]) -> Option<Self> {
        let fields = Fields::new(body);
        if body.len() != Self::LEN || fields.u32_le(36)? != 0 {
            return None;
        }
        Some(Self {
            key_list: fields.u64_le(0)?,
            floor: fields.u64_le(8)?,
            index_key_list: fields.u64_le(16)?,
            index_floor: fields.u64_le(24)?,
            failed_raises: fields.u32_le(32)?,
        })
    }
}

/// How every sealed object of the header is made, and the TPM index whose
/// bits revoke slots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TpmProfile {
    /// The TPM's number for the hash of the PCR bank.
    pub bank: u16,
    /// The AES key bits of the storage primary.
    pub aes: u16,
    /// The PCRs of the policy, one bit each.
    pub pcrs: u32,
    pub revocation_index: u32,
    /// Drawn at random each time an index is defined; 0 for no index yet.
    pub revocation_number: u32,
    /// The bits that must be set in the index: the slots revoked so far.
    pub revoked: u64,
    /// The name of the storage primary.
    pub primary: Vec<u8>,
}

impl TpmProfile {
    const FIXED: usize = 26;

    /// `None` when the primary has no name or one too long.
    #[must_use]
    pub fn encode(&self) -> Option<Vec<u8>> {
        let len = u16::try_from(self.primary.len()).ok()?;
        (len != 0).then(|| {
            [
                &self.bank.to_le_bytes()[..],
                &self.aes.to_le_bytes(),
                &self.pcrs.to_le_bytes(),
                &self.revocation_index.to_le_bytes(),
                &self.revocation_number.to_le_bytes(),
                &self.revoked.to_le_bytes(),
                &len.to_le_bytes(),
                &self.primary,
            ]
            .concat()
        })
    }

    pub(super) fn decode(body: &[u8]) -> Option<Self> {
        let fields = Fields::new(body);
        let profile = Self {
            bank: fields.u16_le(0)?,
            aes: fields.u16_le(2)?,
            pcrs: fields.u32_le(4)?,
            revocation_index: fields.u32_le(8)?,
            revocation_number: fields.u32_le(12)?,
            revoked: fields.u64_le(16)?,
            primary: Vec::from(body.get(Self::FIXED..)?),
        };
        (profile.encode()? == body).then_some(profile)
    }
}
