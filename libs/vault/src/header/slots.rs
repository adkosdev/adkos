//! What a slot of the header holds and how a factor opens it
//! ([the final volume](../../../../docs/volume.md#the-body-of-a-slot)): the
//! cost of a password, the wrapped key, and for a slot with the TPM the
//! object that holds the machine secret. The auth values that let every slot
//! be sealed again, and the TPM's lockout auth, are kept under the machine
//! secret.
//!
//! Attack: `fuzz volume_header`, `mutants libs/vault/src/header/slots.rs`

#[cfg(test)]
mod tests;

use alloc::vec::Vec;

use adkos_bytes::Fields;
use adkos_crypto::{Argon2Refused, Cost, Secret, TAG, argon2id, blake2b_keyed, derive, open, seal};

use super::records::{self, VERSION};
use super::{Header, Kind};
use crate::{Key, NONCE, Refused};

/// The bytes of a factor, of the machine secret and of an auth value.
pub const SECRET: usize = 32;
const SALT: usize = 32;
/// The random bytes a new slot takes: its salt and its nonce.
pub const SLOT_RANDOM: usize = SALT + NONCE;
const TERMS: usize = 8;
const WRAPPED: usize = 64;
/// The bytes every slot has: terms, salt, nonce, wrapped key and tag.
const COMMON: usize = TERMS + SLOT_RANDOM + WRAPPED + TAG;
/// The id of a server's or organization's key, the X25519 share and the
/// ML-KEM-768 ciphertext.
const RECIPIENT: usize = 64 + 32 + 1088;
const TPM_HEAD: usize = 8;
/// The bytes of a policy digest: the size of the TPM's hash, SHA-256,
/// SHA-384 or SHA-512.
const DIGESTS: [usize; 3] = [32, 48, 64];
/// The bits of one revocation index.
const REVOCATION_BITS: u8 = 64;
/// The most password slots one unlock tries, so a forged header cannot keep
/// the machine busy.
pub const MAX_TRIES: usize = 8;
/// A value sealed under the machine secret: a nonce, the value and a tag.
const KEPT: usize = NONCE + SECRET + TAG;
/// The least a stored cost may ask for: it is read before anything is
/// authenticated, so a forged one must not weaken the search.
pub const COST_FLOOR: Cost = Cost {
    memory_kib: 64 * 1024,
    passes: 3,
    lanes: 1,
};
/// The most a stored cost may ask for, so a forged one cannot stop the machine.
pub const COST_CEILING: Cost = Cost {
    memory_kib: 1024 * 1024,
    passes: 16,
    lanes: 4,
};

/// How long a new password should take to try, in milliseconds.
const NEW_TAKES: u64 = 1000;

/// 32 secret bytes: the machine secret, or an auth value of the TPM.
pub type Secret32 = Secret<[u8; SECRET]>;

/// The rule and cost of a slot's password, and whose it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Password {
    /// [`hint`] of the account's name, or 0 for a slot of no account.
    pub hint: u16,
    /// The number of the rule the password was accepted under, never 0.
    pub policy: u8,
    pub cost: Cost,
}

/// What a slot with the TPM keeps of its sealed object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sealed {
    /// The slot's bit in the revocation index.
    pub bit: u8,
    /// The policy digest of each branch the object opens under, all of one
    /// size: one, or two while an update is in progress.
    pub branches: Vec<Vec<u8>>,
    /// The `TPM2B_PRIVATE` and `TPM2B_PUBLIC` the TPM gave.
    pub object: Vec<u8>,
}

/// A slot as read from a header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Slot {
    volume: [u8; 32],
    kind: Kind,
    id: u32,
    body: Body,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Body {
    password: Option<Password>,
    salt: [u8; SALT],
    nonce: [u8; NONCE],
    wrapped: [u8; WRAPPED],
    tag: [u8; TAG],
    recipient: Vec<u8>,
    sealed: Option<Sealed>,
}

/// What a password or a 256-bit secret became under a slot's salt.
#[expect(
    missing_debug_implementations,
    reason = "it holds a secret, which is never formatted"
)]
pub struct Factor {
    salt: [u8; SALT],
    /// The cost a password was stretched at; `None` for a random secret.
    cost: Option<Cost>,
    value: Secret32,
}

/// What a new slot is made of.
#[expect(
    missing_debug_implementations,
    reason = "it holds secrets, which are never formatted"
)]
pub enum NewSlot<'a> {
    /// The volume key under a password and the machine secret.
    TpmPassword {
        password: Password,
        machine: &'a Secret32,
        sealed: Sealed,
        /// The nonce that seals the slot's auth value.
        auth_nonce: [u8; NONCE],
    },
    /// The volume key under a password alone.
    Password { password: Password },
    /// The volume key under the recovery code.
    Recovery,
    /// The machine secret under the device phrase.
    Phrase { machine: &'a Secret32 },
}

impl NewSlot<'_> {
    const fn kind(&self) -> Kind {
        match self {
            Self::TpmPassword { .. } => Kind::TpmPassword,
            Self::Password { .. } => Kind::Password,
            Self::Recovery => Kind::Recovery,
            Self::Phrase { .. } => Kind::Phrase,
        }
    }

    const fn password(&self) -> Option<Password> {
        match self {
            Self::TpmPassword { password, .. } | Self::Password { password } => Some(*password),
            Self::Recovery | Self::Phrase { .. } => None,
        }
    }

    /// The machine secret that is part of the wrapping key.
    const fn machine(&self) -> Option<&Secret32> {
        match self {
            Self::TpmPassword { machine, .. } => Some(machine),
            _ => None,
        }
    }

    fn sealed(&self) -> Option<Sealed> {
        match self {
            Self::TpmPassword { sealed, .. } => Some(sealed.clone()),
            _ => None,
        }
    }

    /// What the slot wraps: the volume `key`, or for the device phrase the
    /// machine secret and zeros.
    fn payload(&self, key: &Key) -> Secret<Key> {
        let Self::Phrase { machine } = self else {
            return Secret::new(*key);
        };
        let mut payload = Secret::<Key>::unfilled();
        for (to, from) in payload.expose_mut().iter_mut().zip(machine.expose()) {
            *to = *from;
        }
        payload
    }
}

/// The hint of the account called `name` on `volume`.
#[must_use]
pub fn hint(volume: &[u8; 32], name: &str) -> u16 {
    let mut digest = [0; 32];
    blake2b_keyed(&mut digest, volume, &[name.as_bytes()]);
    Fields::new(&digest).u16_le(0).unwrap_or_default()
}

/// The secret of the device phrase's slot, from the 256 bits of the phrase,
/// which are also the recovery code.
#[must_use]
pub fn phrase_secret(code: &[u8; SECRET], volume: &[u8; 32]) -> Secret32 {
    short(code, &[], &[b"adkos-crypt5 phrase\0", volume])
}

/// The first 32 bytes of HKDF-SHA512 of `secret` under `salt` and the joined
/// `info`.
fn short(secret: &[u8], salt: &[u8], info: &[&[u8]]) -> Secret32 {
    first_half(&Secret::new(derive(secret, salt, &info.concat())))
}

pub(super) fn first_half(long: &Secret<Key>) -> Secret32 {
    let mut half = Secret32::unfilled();
    for (to, from) in half.expose_mut().iter_mut().zip(long.expose()) {
        *to = *from;
    }
    half
}

impl Factor {
    /// Stretches `typed` at `cost` under `salt`.
    ///
    /// # Errors
    ///
    /// [`Refused::NoMemory`] when there was no memory to stretch it, so it was
    /// never checked, and [`Refused::Wrong`] for a cost outside the bounds.
    pub fn password(typed: &[u8], salt: &[u8; SALT], cost: Cost) -> Result<Self, Refused> {
        if !within_bounds(cost) {
            return Err(Refused::Wrong);
        }
        let mut value = Secret32::unfilled();
        argon2id(typed, salt, cost, value.expose_mut()).map_err(|refused| match refused {
            Argon2Refused::NoMemory => Refused::NoMemory,
            Argon2Refused::BadCost => Refused::Wrong,
        })?;
        Ok(Self {
            salt: *salt,
            cost: Some(cost),
            value,
        })
    }

    /// Stretches `typed` for a new slot, with as many passes as take this
    /// machine up to about a second, and gives the cost it settled on. `clock` reads
    /// milliseconds. The memory stays at the least, since a disk must open with
    /// less of it free than when it was set up, or on another machine.
    ///
    /// # Errors
    ///
    /// [`Refused::NoMemory`] when there was no memory to stretch it even
    /// once; with none for the second time, the first and its cost are kept.
    pub fn new_password(
        typed: &[u8],
        salt: &[u8; SALT],
        clock: impl Fn() -> u64,
    ) -> Result<(Self, Cost), Refused> {
        let before = clock();
        let least = Self::password(typed, salt, COST_FLOOR)?;
        let cost = cost_from(clock().saturating_sub(before));
        if cost == COST_FLOOR {
            return Ok((least, cost));
        }
        match Self::password(typed, salt, cost) {
            Err(Refused::NoMemory) => Ok((least, COST_FLOOR)),
            made => Ok((made?, cost)),
        }
    }

    /// From a secret with 256 random bits or more, which needs no stretching.
    #[must_use]
    pub fn random(secret: &[u8], salt: &[u8; SALT]) -> Self {
        Self {
            salt: *salt,
            cost: None,
            value: short(secret, salt, &[b"adkos-crypt5 factor\0"]),
        }
    }

    /// The auth value of the slot's object in the TPM.
    #[must_use]
    pub fn auth(&self) -> Secret32 {
        short(self.value.expose(), &self.salt, &[b"adkos-crypt5 auth\0"])
    }

    /// The key that wraps what a slot holds, bound to its place in the volume
    /// and to its terms.
    fn wrapping(&self, machine: Option<&Secret32>, info: &[&[u8]]) -> Secret<Key> {
        let machine = machine.map_or(&[][..], |machine| machine.expose());
        let secret = Secret::new([&self.value.expose()[..], machine].concat());
        Secret::new(derive(secret.expose(), &self.salt, &info.concat()))
    }
}

/// The cost for a new password on a machine that took `least` milliseconds for
/// [`COST_FLOOR`]. A clock that did not move says nothing about the machine.
fn cost_from(least: u64) -> Cost {
    let passes = u64::from(COST_FLOOR.passes)
        .saturating_mul(NEW_TAKES)
        .checked_div(least)
        .and_then(|passes| u32::try_from(passes).ok())
        .unwrap_or(COST_FLOOR.passes);
    Cost {
        passes: passes.clamp(COST_FLOOR.passes, COST_CEILING.passes),
        ..COST_FLOOR
    }
}

fn within_bounds(cost: Cost) -> bool {
    (COST_FLOOR.memory_kib..=COST_CEILING.memory_kib).contains(&cost.memory_kib)
        && (COST_FLOOR.passes..=COST_CEILING.passes).contains(&cost.passes)
        && (COST_FLOOR.lanes..=COST_CEILING.lanes).contains(&cost.lanes)
        && cost.memory_kib.is_multiple_of(1024)
}

impl Password {
    fn encode(&self) -> Option<[u8; TERMS]> {
        if self.policy == 0 || !within_bounds(self.cost) {
            return None;
        }
        let [hint_low, hint_high] = self.hint.to_le_bytes();
        let mib = u16::try_from(self.cost.memory_kib.checked_div(1024)?).ok()?;
        let [mib_low, mib_high] = mib.to_le_bytes();
        let passes = u8::try_from(self.cost.passes).ok()?;
        let lanes = u8::try_from(self.cost.lanes).ok()?;
        Some([
            hint_low,
            hint_high,
            self.policy,
            passes,
            lanes,
            0,
            mib_low,
            mib_high,
        ])
    }

    fn decode(terms: [u8; TERMS]) -> Option<Self> {
        let fields = Fields::new(&terms);
        let password = Self {
            hint: fields.u16_le(0)?,
            policy: fields.u8(2)?,
            cost: Cost {
                passes: fields.u8(3)?.into(),
                lanes: fields.u8(4)?.into(),
                memory_kib: u32::from(fields.u16_le(6)?).checked_mul(1024)?,
            },
        };
        (password.encode()? == terms).then_some(password)
    }
}

impl Sealed {
    fn encode(&self) -> Option<Vec<u8>> {
        let [low, high] = u16::try_from(self.object.len()).ok()?.to_le_bytes();
        let branches = u8::try_from(self.branches.len()).ok()?;
        let digest = self.branches.first()?.len();
        let follows = self.bit < REVOCATION_BITS
            && matches!(branches, 1 | 2)
            && DIGESTS.contains(&digest)
            && self.branches.iter().all(|branch| branch.len() == digest)
            && !self.object.is_empty();
        if !follows {
            return None;
        }
        let digest = u8::try_from(digest).ok()?;
        let head = [self.bit, 0, low, high, branches, digest, 0, 0];
        Some([&head, &self.branches.concat()[..], &self.object].concat())
    }

    fn decode(bytes: &Fields<'_>) -> Option<Self> {
        let digest = usize::from(bytes.u8(5)?);
        let digests = usize::from(bytes.u8(4)?).checked_mul(digest)?;
        let branches = bytes.bytes(TPM_HEAD, digests)?;
        let sealed = Self {
            bit: bytes.u8(0)?,
            branches: branches.chunks(digest.max(1)).map(Vec::from).collect(),
            object: Vec::from(
                bytes.bytes(TPM_HEAD.checked_add(digests)?, bytes.u16_le(2)?.into())?,
            ),
        };
        (sealed.encode()? == bytes.bytes(0, bytes.len())?).then_some(sealed)
    }
}

impl Body {
    /// Reads the body of a slot of `kind`; `None` when it breaks a rule of
    /// the format.
    pub(super) fn decode(kind: Kind, bytes: &[u8]) -> Option<Self> {
        let fields = Fields::new(bytes);
        let terms = fields.array(0)?;
        let recipient = if kind.has_recipient() { RECIPIENT } else { 0 };
        let after = COMMON.checked_add(recipient)?;
        let rest = fields.rest(after)?;
        let password = if kind.uses_password() {
            Some(Password::decode(terms)?)
        } else if terms == [0; TERMS] {
            None
        } else {
            return None;
        };
        let sealed = if kind.uses_tpm() {
            Some(Sealed::decode(&rest)?)
        } else if rest.is_empty() {
            None
        } else {
            return None;
        };
        Some(Self {
            password,
            salt: fields.array(8)?,
            nonce: fields.array(40)?,
            wrapped: fields.array(56)?,
            tag: fields.array(120)?,
            recipient: Vec::from(fields.bytes(COMMON, recipient)?),
            sealed,
        })
    }

    fn encode(&self) -> Option<Vec<u8>> {
        let sealed = match &self.sealed {
            Some(sealed) => sealed.encode()?,
            None => Vec::new(),
        };
        Some(
            [
                &self.terms()?[..],
                &self.salt,
                &self.nonce,
                &self.wrapped,
                &self.tag,
                &self.recipient,
                &sealed,
            ]
            .concat(),
        )
    }

    /// The slot's bit in the revocation index, when it uses the TPM.
    pub(super) fn revocation_bit(&self) -> Option<u8> {
        self.sealed.as_ref().map(|sealed| sealed.bit)
    }

    fn terms(&self) -> Option<[u8; TERMS]> {
        self.password
            .map_or(Some([0; TERMS]), |password| password.encode())
    }
}

impl Slot {
    #[must_use]
    pub const fn id(&self) -> u32 {
        self.id
    }

    #[must_use]
    pub const fn kind(&self) -> Kind {
        self.kind
    }

    #[must_use]
    pub const fn salt(&self) -> &[u8; SALT] {
        &self.body.salt
    }

    #[must_use]
    pub const fn password(&self) -> Option<Password> {
        self.body.password
    }

    #[must_use]
    pub const fn sealed(&self) -> Option<&Sealed> {
        self.body.sealed.as_ref()
    }

    /// The volume key, from the slot's `factor` and, for a slot with the TPM,
    /// the `machine` secret its object held; `None` when they are wrong, one
    /// is missing or the slot wraps no volume key.
    #[must_use]
    pub fn volume_key(&self, factor: &Factor, machine: Option<&Secret32>) -> Option<Secret<Key>> {
        if self.kind == Kind::Phrase || self.kind.uses_tpm() != machine.is_some() {
            return None;
        }
        self.unwrap(factor, machine)
    }

    /// The machine secret, from the slot of the device phrase.
    #[must_use]
    pub fn machine_secret(&self, factor: &Factor) -> Option<Secret32> {
        if self.kind != Kind::Phrase {
            return None;
        }
        let padded = self.unwrap(factor, None)?;
        let (machine, zeros) = padded.expose().split_first_chunk::<SECRET>()?;
        (zeros == [0; WRAPPED - SECRET]).then(|| Secret::new(*machine))
    }

    /// Encrypts `payload`, the key the slot is to give, in place.
    fn wrap(
        &mut self,
        factor: &Factor,
        machine: Option<&Secret32>,
        mut payload: Secret<Key>,
    ) -> Option<()> {
        let wrapping = self.wrapping(factor, machine)?;
        self.body.tag = seal(wrapping.expose(), &self.body.nonce, payload.expose_mut());
        self.body.wrapped = *payload.expose();
        Some(())
    }

    fn unwrap(&self, factor: &Factor, machine: Option<&Secret32>) -> Option<Secret<Key>> {
        let wrapping = self.wrapping(factor, machine)?;
        let mut key = Secret::new(self.body.wrapped);
        open(
            wrapping.expose(),
            &self.body.nonce,
            key.expose_mut(),
            &self.body.tag,
        )
        .then_some(key)
    }

    fn wrapping(&self, factor: &Factor, machine: Option<&Secret32>) -> Option<Secret<Key>> {
        let info = [
            &b"adkos-crypt5 wrap\0"[..],
            &self.volume,
            &(self.kind as u16).to_le_bytes(),
            &VERSION.to_le_bytes(),
            &self.id.to_le_bytes(),
            &self.body.terms()?,
        ];
        Some(factor.wrapping(machine, &info))
    }
}

/// `value` sealed under the `machine` secret for the use `info` names.
fn keep(machine: &Secret32, info: &[&[u8]], nonce: &[u8; NONCE], value: &Secret32) -> Vec<u8> {
    let key = Secret::new(derive(machine.expose(), &[], &info.concat()));
    let mut sealed = *value.expose();
    let tag = seal(key.expose(), nonce, &mut sealed);
    [&nonce[..], &sealed, &tag].concat()
}

/// What [`keep`] sealed for the same use.
fn kept(machine: &Secret32, info: &[&[u8]], body: &[u8]) -> Option<Secret32> {
    let fields = Fields::new(body);
    let key = Secret::new(derive(machine.expose(), &[], &info.concat()));
    let mut value = Secret32::new(fields.array(NONCE)?);
    let tag = fields.array(NONCE.checked_add(SECRET)?)?;
    let genuine =
        fields.len() == KEPT && open(key.expose(), &fields.array(0)?, value.expose_mut(), &tag);
    genuine.then_some(value)
}

/// Whether `body` has the size of a value sealed under the machine secret.
pub(super) const fn is_kept(body: &[u8]) -> bool {
    body.len() == KEPT
}

const RESEAL: &[u8] = b"adkos-crypt5 reseal\0";
const LOCKOUT: &[u8] = b"adkos-crypt5 lockout\0";

impl Header {
    /// The slots of `kind`, lowest id first.
    #[must_use]
    pub fn slots(&self, kind: Kind) -> Vec<Slot> {
        let mut slots: Vec<_> = self
            .records
            .iter()
            .filter(|record| record.known() == Some(kind))
            .filter_map(|record| {
                Some(Slot {
                    volume: self.volume,
                    kind,
                    id: record.id,
                    body: Body::decode(kind, &record.body)?,
                })
            })
            .collect();
        slots.sort_unstable_by_key(Slot::id);
        slots
    }

    /// The password slots, with the TPM or without, that an unlock with
    /// `hint` tries: lowest id first and never more than [`MAX_TRIES`].
    #[must_use]
    pub fn password_slots(&self, hint: u16) -> Vec<Slot> {
        let mut slots = self.slots(Kind::TpmPassword);
        slots.extend(self.slots(Kind::Password));
        slots.retain(|slot| {
            slot.password()
                .is_some_and(|password| password.hint == hint)
        });
        slots.sort_unstable_by_key(Slot::id);
        slots.truncate(MAX_TRIES);
        slots
    }

    /// Adds a slot that `factor`, made under the salt at the start of
    /// `random`, opens to the volume `key`, or to the machine secret for the
    /// device phrase; answers its id. `None`, with nothing changed, when
    /// `factor` is of another salt or cost, [`MAX_TRIES`] password slots have
    /// the same hint, or the header would break a rule of the format, such as
    /// two slots with one revocation bit or too many with the TPM.
    pub fn wrap_slot(
        &mut self,
        new: &NewSlot<'_>,
        factor: &Factor,
        key: &Key,
        random: &[u8; SLOT_RANDOM],
    ) -> Option<u32> {
        let (salt, nonce) = random.split_first_chunk::<SALT>()?;
        let kind = new.kind();
        let password = new.password();
        let crowded =
            password.is_some_and(|password| self.password_slots(password.hint).len() >= MAX_TRIES);
        if factor.salt != *salt || factor.cost != password.map(|password| password.cost) || crowded
        {
            return None;
        }
        let mut slot = Slot {
            volume: self.volume,
            kind,
            id: self.next_slot,
            body: Body {
                password,
                salt: *salt,
                nonce: nonce.try_into().ok()?,
                wrapped: [0; WRAPPED],
                tag: [0; TAG],
                recipient: Vec::new(),
                sealed: new.sealed(),
            },
        };
        slot.wrap(factor, new.machine(), new.payload(key))?;
        let id = self.add_slot(kind, slot.body.encode()?)?;
        if let NewSlot::TpmPassword {
            machine,
            auth_nonce,
            ..
        } = new
        {
            let info = self.reseal_info(&id.to_le_bytes()).concat();
            let auth = keep(machine, &[&info], auth_nonce, &factor.auth());
            self.set_record(Kind::SlotAuth, id, auth);
        }
        if records::check(&self.records, self.next_slot).is_err() {
            self.remove_slot(id);
            self.next_slot = id;
            return None;
        }
        Some(id)
    }

    /// Replaces what slot `id` keeps of its object in the TPM, after sealing
    /// it again; `None` when it is no slot with the TPM or `sealed` breaks a
    /// rule of the format by itself. A bit another slot has is refused when the
    /// header is encoded, so that several slots can move to a new index.
    pub fn seal_again(&mut self, id: u32, sealed: Sealed) -> Option<()> {
        let record = self
            .records
            .iter_mut()
            .find(|record| record.id == id && record.known().is_some_and(Kind::uses_tpm))?;
        let mut body = Body::decode(record.known()?, &record.body)?;
        body.sealed = Some(sealed);
        record.body = body.encode()?;
        Some(())
    }

    /// The auth value of the object of slot `id`, which the `machine` secret
    /// opens, to seal it again.
    #[must_use]
    pub fn slot_auth(&self, id: u32, machine: &Secret32) -> Option<Secret32> {
        let body = self.record(Kind::SlotAuth, id)?;
        kept(machine, &self.reseal_info(&id.to_le_bytes()), body)
    }

    /// The TPM's lockout auth, which the `machine` secret opens.
    #[must_use]
    pub fn lockout_auth(&self, machine: &Secret32) -> Option<Secret32> {
        let body = self.record(Kind::LockoutAuth, 0)?;
        kept(machine, &[LOCKOUT, &self.volume], body)
    }

    /// Keeps `auth`, the TPM's lockout auth, under the `machine` secret.
    pub fn set_lockout_auth(&mut self, auth: &Secret32, machine: &Secret32, nonce: &[u8; NONCE]) {
        let body = keep(machine, &[LOCKOUT, &self.volume], nonce, auth);
        self.set_record(Kind::LockoutAuth, 0, body);
    }

    /// The lowest revocation bit that no slot has and none had before, for a
    /// new slot; `None` without a TPM profile, or when the index has run out
    /// of bits.
    #[must_use]
    pub fn free_bit(&self) -> Option<u8> {
        let revoked = self.tpm_profile()?.revoked;
        let used = self
            .sealed_bits()
            .fold(revoked, |used, (_, bit)| used | 1 << bit);
        u8::try_from(used.trailing_ones())
            .ok()
            .filter(|bit| *bit < REVOCATION_BITS)
    }

    /// Removes the TPM slot `id` and adds its bit to those the index must
    /// have set. `None`, changing nothing, when there is no such slot or no
    /// TPM profile.
    pub fn revoke_slot(&mut self, id: u32) -> Option<()> {
        let mut profile = self.tpm_profile()?;
        let (_, bit) = self.sealed_bits().find(|(slot, _)| *slot == id)?;
        profile.revoked |= 1 << bit;
        let body = profile.encode()?;
        self.remove_slot(id);
        self.set_record(Kind::TpmProfile, 0, body);
        Some(())
    }

    /// The id and revocation bit of each slot with the TPM.
    fn sealed_bits(&self) -> impl Iterator<Item = (u32, u8)> {
        self.records.iter().filter_map(|record| {
            let bit = Body::decode(record.known()?, &record.body)?.revocation_bit()?;
            Some((record.id, bit))
        })
    }

    fn reseal_info<'a>(&'a self, id: &'a [u8; 4]) -> [&'a [u8]; 3] {
        [RESEAL, &self.volume, id]
    }
}
