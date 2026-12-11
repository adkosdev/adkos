//! Key slots of an encrypted volume. Each slot wraps the same volume key
//! under one factor, so factors can be added or removed without encrypting
//! the volume again, and no slot opens with the TPM alone. Slot kinds fix
//! their algorithms in code and the caller gives the Argon2id cost, so the
//! header names no parameter an attacker could weaken, and a MAC under the
//! volume key covers the whole header.

use alloc::vec::Vec;

use adkos_crypto::{Cost, TAG, derive, hmac, tags_match};

use crate::{Key, RECORD, WRAP_RANDOM, unlock, wrap};

pub const MAGIC: &[u8] = b"adkos-slots-1\0";
pub const MAX_SLOTS: usize = 8;
pub const MIN_PIN: usize = 8;
/// The largest volume header: what sealed the machine secret, the sealed
/// blob, its length and the slot header, room for eight PIN or recovery
/// slots and one network slot.
pub const MAX_HEADER: usize = 3072;
/// The random bytes of a recovery code or of a server's disk secret.
pub const CODE: usize = 32;
const GROUPS: usize = 8;
const GROUP_DIGITS: usize = 2 * CODE / GROUPS;
/// A code as shown: eight groups of eight hex digits and a check digit,
/// joined by `-`.
pub const CODE_TEXT: usize = GROUPS * (GROUP_DIGITS + 1) + GROUPS - 1;
const SEALED_LEN: usize = 2;
const VERSION: u8 = 1;
const SLOT_HEADER: usize = 4;
const MAC_LABEL: &[u8] = b"adkos slot header";
const BLOCK_SEAL_LABEL: &[u8] = b"adkos volume seal";
/// The length of [`block_seal_key`].
pub const BLOCK_SEAL_KEY: usize = 32;
/// The kind of the slot that records the boot the TPM secret was sealed to.
/// It wraps no key, so readers that do not know it skip it like any unknown
/// kind.
const BOOT: u8 = 6;
/// The longest boot record: a hash identifier and two SHA-512 PCR values.
pub const MAX_BOOT: usize = 2 + 2 * 64;
/// The kind of the slot that records the name of the key that writes the
/// TPM's release index, which raising the index needs before the volume is
/// mounted. Like [`BOOT`], it wraps no key.
const WRITER: u8 = 7;
/// The longest key name: a hash identifier and a SHA-512 digest.
pub const MAX_WRITER: usize = 2 + 64;
/// The kind of the slot that records the mode the machine was installed
/// in ([modes](../../../docs/installer.md#modes)), one byte other than 0;
/// a header without one records the `strict` mode, 0, and a header sealed
/// without a TPM records none, since only the TPM says which mode booted.
/// Like [`BOOT`], it wraps no key.
const MODE: u8 = 8;
/// The kind of the slot that holds the blob of the Secure Boot key that
/// writes the TPM's release index, so that the key is stored with the name
/// [`WRITER`] records and cannot be lost apart from it. The TPM protects
/// the blob itself. Like [`BOOT`], it wraps no key.
const WRITER_KEY: u8 = 9;
/// The longest blob of the release index's writer: an RSA-2048 key's,
/// about 700 bytes, with room for a network slot beside it.
pub const MAX_WRITER_KEY: usize = 832;
/// The kind of the slot that marks a volume sealed to a discrete TPM whose
/// maker could not be verified, as its owner confirmed at the console
/// ([TPM hardening](../../../docs/tpm.md#the-tpm-bus)). It records nothing
/// and, like [`BOOT`], wraps no key.
const UNVERIFIED: u8 = 10;

/// What sealed the machine secret in a volume header, so that other
/// mechanisms can be added without changing the format again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sealer {
    /// Nothing: the machine has no TPM and the sealed blob is empty.
    None = 0,
    /// A TPM 2.0, whose sealed blob follows.
    Tpm2 = 1,
}

impl Sealer {
    fn from_byte(byte: u8) -> Option<Self> {
        [Self::None, Self::Tpm2]
            .into_iter()
            .find(|sealer| *sealer as u8 == byte)
    }

    /// Whether a header of this sealer may hold `blob`: nothing sealed
    /// holds no blob, and a seal holds one.
    fn holds(self, blob: &[u8]) -> bool {
        (self == Self::None) == blob.is_empty()
    }
}

/// What a slot asks for besides its record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Factor {
    /// A PIN typed at boot, combined with the secret sealed in the TPM.
    TpmPin = 1,
    /// A PIN typed at boot, on a machine without a TPM.
    Pin = 2,
    /// The printed recovery code, which works without the TPM.
    Recovery = 3,
    /// A key served over the network to a hybrid X25519 + ML-KEM-768 share,
    /// combined with the TPM secret (reserved: no slot of this kind opens yet).
    TpmNetwork = 4,
    /// The volume key encrypted to an organization's hybrid public key
    /// (reserved: no slot of this kind opens yet).
    Escrow = 5,
}

impl Factor {
    fn from_byte(byte: u8) -> Option<Self> {
        let all = [
            Self::TpmPin,
            Self::Pin,
            Self::Recovery,
            Self::TpmNetwork,
            Self::Escrow,
        ];
        all.into_iter().find(|factor| *factor as u8 == byte)
    }

    fn label(self) -> &'static str {
        match self {
            Self::TpmPin => "volume tpm and pin",
            Self::Pin => "volume pin",
            Self::Recovery => "volume recovery",
            Self::TpmNetwork => "volume tpm and network",
            Self::Escrow => "volume escrow",
        }
    }

    fn implemented(self) -> bool {
        matches!(self, Self::TpmPin | Self::Pin | Self::Recovery)
    }

    fn uses_tpm(self) -> bool {
        matches!(self, Self::TpmPin | Self::TpmNetwork)
    }

    fn uses_pin(self) -> bool {
        matches!(self, Self::TpmPin | Self::Pin)
    }
}

/// A PIN of at least `MIN_PIN` characters with both letters and digits, so
/// Argon2id has more than a few thousand guesses to slow down.
#[must_use]
pub fn strong_pin(pin: &[u8]) -> bool {
    pin.len() >= MIN_PIN
        && pin.iter().any(u8::is_ascii_alphabetic)
        && pin.iter().any(u8::is_ascii_digit)
}

/// Wraps `key` under `factor` into one encoded slot: `secret` is the PIN or
/// the recovery code and `machine` the TPM secret, which factors that do not
/// use the TPM ignore.
#[must_use]
pub fn slot(
    factor: Factor,
    secret: &[u8],
    machine: &[u8],
    random: &[u8; WRAP_RANDOM],
    key: &Key,
    cost: Cost,
) -> Option<Vec<u8>> {
    let allowed = factor.implemented()
        && (!factor.uses_tpm() || !machine.is_empty())
        && (!factor.uses_pin() || strong_pin(secret));
    if !allowed {
        return None;
    }
    let machine = if factor.uses_tpm() { machine } else { &[] };
    let record = wrap(factor.label(), secret, machine, random, key, cost)?;
    let len = u16::try_from(RECORD).ok()?;
    let mut slot = Vec::with_capacity(SLOT_HEADER + RECORD);
    slot.extend_from_slice(&[factor as u8, VERSION]);
    slot.extend_from_slice(&len.to_le_bytes());
    slot.extend_from_slice(&record);
    Some(slot)
}

/// A slot that records `boot`, a digest of the measured boot the TPM secret
/// was sealed to, so that only the same boot seals a new secret after the
/// TPM changed; `None` past [`MAX_BOOT`]. The header's MAC covers it.
#[must_use]
pub fn boot_slot(boot: &[u8]) -> Option<Vec<u8>> {
    record_slot(BOOT, boot, MAX_BOOT)
}

/// A slot that records `writer`, the name of the key that writes the TPM's
/// release index; `None` past [`MAX_WRITER`]. The header's MAC covers it.
#[must_use]
pub fn writer_slot(writer: &[u8]) -> Option<Vec<u8>> {
    record_slot(WRITER, writer, MAX_WRITER)
}

/// A slot that holds `blob`, the Secure Boot key that writes the TPM's
/// release index; `None` past [`MAX_WRITER_KEY`]. The header's MAC covers
/// it.
#[must_use]
pub fn writer_key_slot(blob: &[u8]) -> Option<Vec<u8>> {
    record_slot(WRITER_KEY, blob, MAX_WRITER_KEY)
}

/// A slot that records `mode`, the value of the mode the machine was
/// installed in. The header's MAC covers it.
#[must_use]
pub fn mode_slot(mode: u8) -> Option<Vec<u8>> {
    record_slot(MODE, &[mode], 1)
}

/// A slot that marks the volume as sealed to a TPM not verified. The
/// header's MAC covers it.
#[must_use]
pub fn unverified_slot() -> Option<Vec<u8>> {
    record_slot(UNVERIFIED, &[], 0)
}

fn record_slot(kind: u8, record: &[u8], max: usize) -> Option<Vec<u8>> {
    let len = u16::try_from(record.len())
        .ok()
        .filter(|_| record.len() <= max)?;
    Some([&[kind, VERSION][..], &len.to_le_bytes(), record].concat())
}

/// The boot recorded in `header`, unauthenticated: use it only to choose
/// what to ask for.
#[must_use]
pub fn recorded_boot(header: &[u8]) -> Option<&[u8]> {
    recorded(header, BOOT)
}

/// The release index's writer recorded in `header`, unauthenticated: use
/// it only to choose what to ask for.
#[must_use]
pub fn recorded_writer(header: &[u8]) -> Option<&[u8]> {
    recorded(header, WRITER)
}

/// The blob of the release index's writer held in `header`,
/// unauthenticated: the TPM checks the blob when it loads it, and the seal
/// opens only under the index its name writes.
#[must_use]
pub fn recorded_writer_key(header: &[u8]) -> Option<&[u8]> {
    recorded(header, WRITER_KEY)
}

/// Whether `header` holds a record that only a seal to the TPM writes: a
/// slot of a factor that uses the TPM, the boot, the release index's writer
/// or its blob, a mode or the mark of a TPM not verified. Unauthenticated:
/// a header whose sealed blob is empty but that holds one was emptied
/// outside the MAC, and refusing it beats claiming the password opens it.
#[must_use]
pub fn tpm_records(header: &[u8]) -> bool {
    parse(header).is_some_and(|(slots, _)| {
        slots.iter().any(|slot| {
            Factor::from_byte(slot.kind).is_some_and(Factor::uses_tpm)
                || matches!(slot.kind, BOOT | WRITER | WRITER_KEY | MODE | UNVERIFIED)
        })
    })
}

fn recorded(header: &[u8], kind: u8) -> Option<&[u8]> {
    let (slots, _) = parse(header)?;
    slots
        .iter()
        .find(|slot| slot.kind == kind && slot.version == VERSION)
        .map(|slot| slot.payload)
}

/// The boot recorded in `header`, once the header's MAC checks under the
/// volume `key`.
#[must_use]
pub fn authentic_boot<'h>(header: &'h [u8], key: &Key) -> Option<&'h [u8]> {
    authentic(header, key, BOOT)
}

/// The release index's writer recorded in `header`, once the header's MAC
/// checks under the volume `key`.
#[must_use]
pub fn authentic_writer<'h>(header: &'h [u8], key: &Key) -> Option<&'h [u8]> {
    authentic(header, key, WRITER)
}

/// The blob of the release index's writer held in `header`, once the
/// header's MAC checks under the volume `key`.
#[must_use]
pub fn authentic_writer_key<'h>(header: &'h [u8], key: &Key) -> Option<&'h [u8]> {
    authentic(header, key, WRITER_KEY)
}

/// Whether `header` marks the volume as sealed to a TPM not verified, once
/// the header's MAC checks under the volume `key`.
#[must_use]
pub fn authentic_unverified(header: &[u8], key: &Key) -> bool {
    authentic(header, key, UNVERIFIED).is_some()
}

/// `header` without its mark of a TPM not verified, authenticated again
/// under the volume `key`; `None` when its MAC does not check under `key`.
#[must_use]
pub fn without_unverified(header: &[u8], key: &Key) -> Option<Vec<u8>> {
    let (slots, _) = parse(header).filter(|_| checks(header, key))?;
    let kept = slots
        .iter()
        .filter(|slot| (slot.kind, slot.version) != (UNVERIFIED, VERSION))
        .map(|slot| {
            let len = u16::try_from(slot.payload.len()).ok()?;
            Some(
                [
                    &[slot.kind, slot.version][..],
                    &len.to_le_bytes(),
                    slot.payload,
                ]
                .concat(),
            )
        })
        .collect::<Option<Vec<_>>>()?;
    encode(key, &kept)
}

/// The mode recorded in `header`, unauthenticated: use it only to choose
/// what to ask for. See [`authentic_mode`].
#[must_use]
pub fn recorded_mode(header: &[u8]) -> Option<u8> {
    let (slots, _) = parse(header)?;
    let mut records = slots.iter().filter(|slot| slot.kind == MODE);
    let Some(record) = records.next() else {
        return Some(0);
    };
    match (records.next(), record.version, record.payload) {
        (None, VERSION, &[mode]) if mode != 0 => Some(mode),
        _ => None,
    }
}

/// The mode recorded in `header`, `strict` (0) when it records none, once
/// the header's MAC checks under the volume `key`; `None` for a forged
/// header, or a record this reader does not understand: of another
/// version, repeated, not one byte, or 0, which only the absence of a
/// record means.
#[must_use]
pub fn authentic_mode(header: &[u8], key: &Key) -> Option<u8> {
    checks(header, key).then(|| recorded_mode(header)).flatten()
}

fn authentic<'h>(header: &'h [u8], key: &Key, kind: u8) -> Option<&'h [u8]> {
    checks(header, key)
        .then(|| recorded(header, kind))
        .flatten()
}

/// Whether the MAC of `header` checks under the volume `key`.
fn checks(header: &[u8], key: &Key) -> bool {
    let Some((_, body)) = parse(header) else {
        return false;
    };
    let Some((signed, stored)) = header.split_at_checked(body) else {
        return false;
    };
    stored
        .try_into()
        .is_ok_and(|stored| tags_match(&mac(key, signed), stored))
}

fn mac(key: &Key, body: &[u8]) -> [u8; TAG] {
    let mac_key = derive(key, MAC_LABEL, MAGIC);
    let mut tag = [0; TAG];
    tag.copy_from_slice(&hmac(&mac_key, &[body])[..TAG]);
    tag
}

/// The header that lists `slots`, authenticated under the volume `key`, or
/// `None` when there are none, more than `MAX_SLOTS` or one is not a whole
/// encoded slot.
#[must_use]
pub fn encode(key: &Key, slots: &[Vec<u8>]) -> Option<Vec<u8>> {
    let mut header = Vec::from(MAGIC);
    header.push(u8::try_from(slots.len()).ok()?);
    for slot in slots {
        header.extend_from_slice(slot);
    }
    let tag = mac(key, &header);
    header.extend_from_slice(&tag);
    let (parsed, _) = parse(&header)?;
    let whole = parsed
        .iter()
        .zip(slots)
        .all(|(stored, slot)| stored.payload.len().checked_add(SLOT_HEADER) == Some(slot.len()));
    whole.then_some(header)
}

/// One slot as stored: its kind byte, version and payload.
struct Stored<'a> {
    kind: u8,
    version: u8,
    payload: &'a [u8],
}

/// Splits `header` into its slots and the length of what the MAC covers,
/// or `None` when it is not a well-formed slot header.
fn parse(header: &[u8]) -> Option<(Vec<Stored<'_>>, usize)> {
    let rest = header.strip_prefix(MAGIC)?;
    let (&count, mut rest) = rest.split_first()?;
    let count = usize::from(count);
    if count == 0 || count > MAX_SLOTS {
        return None;
    }
    let mut slots = Vec::with_capacity(count);
    for _ in 0..count {
        let (&[kind, version, low, high], after) = rest.split_first_chunk::<SLOT_HEADER>()?;
        let len = usize::from(u16::from_le_bytes([low, high]));
        let (payload, after) = after.split_at_checked(len)?;
        slots.push(Stored {
            kind,
            version,
            payload,
        });
        rest = after;
    }
    let body = header
        .len()
        .checked_sub(TAG)
        .filter(|_| rest.len() == TAG)?;
    Some((slots, body))
}

fn usable<'a>(slot: &Stored<'a>) -> Option<(Factor, &'a [u8])> {
    let factor = Factor::from_byte(slot.kind)?;
    let known = factor.implemented() && slot.version == VERSION && slot.payload.len() == RECORD;
    known.then_some((factor, slot.payload))
}

/// The factors of the slots in `header` this code can open, in order. The
/// header is not authenticated yet: use this only to choose what to ask for.
#[must_use]
pub fn factors(header: &[u8]) -> Vec<Factor> {
    parse(header).map_or_else(Vec::new, |(slots, _)| {
        slots
            .iter()
            .filter_map(usable)
            .map(|(factor, _)| factor)
            .collect()
    })
}

/// The volume key from the first slot of `factor` that `secret` and
/// `machine` open, once the header's MAC checks under it.
#[must_use]
pub fn open(
    header: &[u8],
    factor: Factor,
    secret: &[u8],
    machine: &[u8],
    cost: Cost,
) -> Option<Key> {
    let (slots, body) = parse(header)?;
    let machine = if factor.uses_tpm() { machine } else { &[] };
    let key = slots
        .iter()
        .filter_map(usable)
        .filter(|(kind, _)| *kind == factor)
        .find_map(|(_, record)| unlock(factor.label(), secret, machine, record, cost))?;
    let (signed, stored) = header.split_at(body);
    tags_match(&mac(&key, signed), stored.try_into().ok()?).then_some(key)
}

/// Whether `typed` opens a slot only the machine's owner holds: the PIN slot
/// (with the TPM secret `machine` when the volume has one), or the recovery
/// slot when `typed` has the shape of a code. A server's disk secret, typed at
/// every boot, has that shape too, so it is only tried against the recovery
/// slot and proves nothing.
#[must_use]
pub fn proves_owner(header: &[u8], typed: &[u8], machine: Option<&[u8]>, cost: Cost) -> bool {
    let key = match (parse_code(typed), machine) {
        (Some(code), _) => open(header, Factor::Recovery, &code, &[], cost),
        (None, None) => open(header, Factor::Pin, typed, &[], cost),
        (None, Some(machine)) => open(header, Factor::TpmPin, typed, machine, cost),
    };
    key.is_some()
}

/// The check digit of a group's digits (Luhn mod 16), which catches any one
/// changed digit and any two swapped neighbours but `0` and `f`.
fn check_digit(digits: &[u8]) -> u8 {
    let sum = digits
        .iter()
        .rev()
        .enumerate()
        .fold(0_u8, |sum, (at, &digit)| {
            let addend = if at % 2 == 0 {
                digit.saturating_mul(2)
            } else {
                digit
            };
            sum.saturating_add(addend / 16).saturating_add(addend % 16)
        });
    16_u8.saturating_sub(sum % 16) % 16
}

/// `code` as shown to the person: [`CODE_TEXT`] characters.
#[must_use]
pub fn code_text(code: &[u8; CODE]) -> [u8; CODE_TEXT] {
    let mut text = [b'-'; CODE_TEXT];
    let groups = text.chunks_mut(GROUP_DIGITS + 2);
    for (places, bytes) in groups.zip(code.chunks_exact(CODE / GROUPS)) {
        let digits: Vec<u8> = bytes
            .iter()
            .flat_map(|byte| [byte >> 4, byte & 0xf])
            .collect();
        let shown = digits.iter().copied().chain([check_digit(&digits)]);
        for (place, digit) in places.iter_mut().zip(shown) {
            *place = super::hex(digit);
        }
    }
    text
}

/// The bytes of a code typed as [`code_text`] shows it, in either case, or
/// `None` when its shape is wrong or a group fails its check digit.
#[must_use]
pub fn parse_code(text: &[u8]) -> Option<[u8; CODE]> {
    if text.len() != CODE_TEXT {
        return None;
    }
    let mut code = [0; CODE];
    let mut groups = text.split(|&byte| byte == b'-');
    for bytes in code.chunks_exact_mut(CODE / GROUPS) {
        let group = groups
            .next()
            .filter(|group| group.len() == GROUP_DIGITS + 1)?;
        let digits = group
            .iter()
            .map(|&byte| hex_digit(byte))
            .collect::<Option<Vec<u8>>>()?;
        let (check, digits) = digits.split_last()?;
        if check_digit(digits) != *check {
            return None;
        }
        for (byte, &[high, low]) in bytes.iter_mut().zip(digits.as_chunks::<2>().0) {
            *byte = high << 4 | low;
        }
    }
    Some(code)
}

fn hex_digit(byte: u8) -> Option<u8> {
    let lower = byte.to_ascii_lowercase();
    super::HEX_DIGITS
        .iter()
        .position(|&digit| digit == lower)
        .and_then(|value| u8::try_from(value).ok())
}

/// The volume header: `sealer`, the length of `blob`, the blob it sealed
/// (empty with [`Sealer::None`] alone), and the slot header from [`encode`];
/// `None` past [`MAX_HEADER`] or with a blob that `sealer` cannot hold.
#[must_use]
pub fn pack(sealer: Sealer, blob: &[u8], slots: &[u8]) -> Option<Vec<u8>> {
    let len = u16::try_from(blob.len())
        .ok()
        .filter(|_| sealer.holds(blob))?;
    let header = [&[sealer as u8][..], &len.to_le_bytes(), blob, slots].concat();
    (header.len() <= MAX_HEADER).then_some(header)
}

/// The sealer, the sealed blob and the slot header that [`pack`] joined, or
/// `None` for an unknown sealer or a blob it cannot hold.
#[must_use]
pub fn unpack(header: &[u8]) -> Option<(Sealer, &[u8], &[u8])> {
    if header.len() > MAX_HEADER {
        return None;
    }
    let (&byte, rest) = header.split_first()?;
    let sealer = Sealer::from_byte(byte)?;
    let (&len, rest) = rest.split_first_chunk::<SEALED_LEN>()?;
    let (blob, slots) = rest.split_at_checked(usize::from(u16::from_le_bytes(len)))?;
    sealer.holds(blob).then_some((sealer, blob, slots))
}

/// The key that authenticates the blocks of a volume opened with `key`,
/// kept apart from the key that encrypts them.
#[must_use]
pub fn block_seal_key(key: &Key) -> [u8; BLOCK_SEAL_KEY] {
    let derived = derive(key, BLOCK_SEAL_LABEL, b"");
    let mut seal = [0; BLOCK_SEAL_KEY];
    seal.copy_from_slice(&derived[..BLOCK_SEAL_KEY]);
    seal
}

#[cfg(test)]
mod tests;
