//! TPM 2.0 commands and responses for sealing the machine secret to the
//! measured boot. The secret is released through a policy session salted with
//! an ECDH share against the storage primary key, so it crosses the bus
//! encrypted, and the primary is checked against the name pinned when sealing.
//! A sealed blob records its [`Profile`], the hash and AES key size chosen
//! when sealing, and is always released with it.
//!
//! Crypto: wraps adkos-crypto; ours: TPM key derivations
//!
//! Attack: `fuzz tpm_responses`, `mutants libs/tpm/src/*.rs`,
//! `libs/tpm/src/proofs.rs::the_declared_size_is_checked_before_use`

#![no_std]
#![forbid(unsafe_code)]

#[macro_use]
extern crate alloc;

use alloc::vec::Vec;

use adkos_bytes::be;
use adkos_crypto::Secret;

const NO_SESSIONS: u16 = 0x8001;
const SESSIONS: u16 = 0x8002;
const HEADER: usize = 10;
const OWNER: u32 = 0x4000_0001;
const NOBODY: u32 = 0x4000_0007;
const PASSWORD: u32 = 0x4000_0009;
const SHA256: u16 = 0x000b;
const SHA384: u16 = 0x000c;
const NULL: u16 = 0x0010;
const ECC: u16 = 0x0023;
const KEYED_HASH: u16 = 0x0008;
const HMAC: u16 = 0x0005;
const AES: u16 = 0x0006;
const XOR: u16 = 0x000a;
const CFB: u16 = 0x0043;
const P256: u16 = 0x0003;
const STORAGE: u32 = 0x0003_0472;
/// `fixedTPM` and `fixedParent`: a sealed object released only through its
/// policy, whose wrong auth values count towards the TPM's lockout.
const SEALED: u32 = 0x0000_0012;
const RSA: u16 = 0x0001;
const RSASSA: u16 = 0x0014;
/// `fixedTPM`, `fixedParent`, `sensitiveDataOrigin`, `userWithAuth`, `noDA`
/// and `sign`: a key made in this TPM, used with its auth value alone, whose
/// wrong guesses do not count towards the TPM's lockout.
const SIGNING: u32 = 0x0004_0472;
/// The modulus of a Secure Boot key, in bytes: RSA-2048, the one size every
/// UEFI firmware verifies.
pub const MODULUS: usize = 256;
const CREATE: u32 = 0x153;
const LOAD: u32 = 0x157;
const CREATE_PRIMARY: u32 = 0x131;
const START_AUTH_SESSION: u32 = 0x176;
const HIERARCHY_CHANGE_AUTH: u32 = 0x129;
const DICTIONARY_ATTACK_PARAMETERS: u32 = 0x13a;
const NV_READ: u32 = 0x14e;
const NV_WRITE: u32 = 0x137;
const NV_DEFINE_SPACE: u32 = 0x12a;
const NV_UNDEFINE_SPACE: u32 = 0x122;
const NV_INCREMENT: u32 = 0x134;
const POLICY_NV: u32 = 0x149;
const POLICY_SECRET: u32 = 0x151;
const POLICY_OR: u32 = 0x171;
const POLICY: u8 = 0x01;
const HMAC_SESSION: u8 = 0x00;
const ENCRYPT: u8 = 0x40;
const DECRYPT: u8 = 0x20;
const CLEAR: u16 = 0;
const POLICY_PCR: u32 = 0x17f;
const POLICY_AUTH_VALUE: u32 = 0x16b;
const UNSEAL: u32 = 0x15e;
const GET_CAPABILITY: u32 = 0x17a;
const PCR_READ: u32 = 0x17e;
const TEST_PARMS: u32 = 0x18a;
const SIGN: u32 = 0x15d;
/// `TPM_ST_HASHCHECK`: the tag of the empty ticket an unrestricted key signs with.
const HASHCHECK: u16 = 0x8024;
const CAP_PCRS: u32 = 5;
const CAP_PROPERTIES: u32 = 6;
const PERMANENT: u32 = 0x200;
const LOCKOUT_AUTH_SET: u32 = 1 << 2;
pub const PCR: u32 = 15;
pub const MEASURED: u32 = 12;
/// The PCR where the firmware measures each UEFI application it starts, the
/// loader among them, before running it.
pub const BOOT_MANAGER: u32 = 4;
/// The PCR where the firmware measures the Secure Boot state, its key
/// databases and the key that let each image run.
pub const SECURE_BOOT: u32 = 7;
/// The PCR where the loader measures the boot options, when there are any.
pub const OPTIONS: u32 = 13;
/// The PCR where the loader measures the [`RELEASE`] index it read.
pub const RELEASE_PCR: u32 = 14;
/// The PCRs a secret is sealed to, in the order the TPM reports them: the
/// loader the firmware ran, the Secure Boot state, the root key the loader
/// measured, the boot options, the release index the loader read and PCR
/// 15, which `users` caps after unsealing. PCR 15 is sealed at its reset
/// value, and PCR 13 as the disk's mode leaves it (see [`options_pcr`]).
pub const SEALED_PCRS: [u32; 6] = [
    BOOT_MANAGER,
    SECURE_BOOT,
    MEASURED,
    OPTIONS,
    RELEASE_PCR,
    PCR,
];
pub const INITIALIZE: u32 = 0x100;
pub const MALFORMED: u32 = u32::MAX;
/// The NV index of the boot counter that sealed volumes record as their epoch.
pub const COUNTER: u32 = 0x0180_ad00;
/// The answer to defining an index that already exists.
pub const DEFINED: u32 = 0x14c;
const AUTH_WRITE: u32 = 1 << 2;
const NV_COUNTER: u32 = 1 << 4;
const POLICY_WRITE: u32 = 1 << 3;
const WRITE_ALL: u32 = 1 << 12;
const OWNER_READ: u32 = 1 << 17;
const AUTH_READ: u32 = 1 << 18;
const NO_DA: u32 = 1 << 25;
const WRITTEN: u32 = 1 << 29;
const COUNTER_ATTRIBUTES: u32 = AUTH_WRITE | NV_COUNTER | AUTH_READ | NO_DA;
/// The NV index that keeps the key list version and the security floor the
/// loader enforces, each a big-endian `u64`, in that order.
pub const RELEASE: u32 = 0x0180_ad01;
/// The size of the [`RELEASE`] index: the key list version, then the floor.
pub const RELEASE_SIZE: u16 = 16;
/// The hash of the [`RELEASE`] index's name and write policy, which the
/// policy session that writes it must use.
pub const RELEASE_HASH: Hash = Hash::Sha256;
const RELEASE_ATTRIBUTES: u32 = POLICY_WRITE | WRITE_ALL | OWNER_READ | NO_DA;
/// The persistent handle of the release index's writer, the machine's
/// Secure Boot key, so raising the index, signing and certifying do not
/// depend on the blob the volume header keeps. It lies in the owner's
/// range of persistent objects, above the storage primaries
/// (`0x8100_0000` to `0x8100_FFFF`) and the endorsement keys (`0x8101_0000`
/// to `0x8101_FFFF`) that the TCG reserves, and below the platform's range
/// (`0x8180_0000` on); its low half matches the NV indexes' `ad` prefix.
pub const WRITER_HANDLE: u32 = 0x8102_ad01;
const EVICT_CONTROL: u32 = 0x120;
const READ_PUBLIC: u32 = 0x173;
const NV_READ_PUBLIC: u32 = 0x169;
/// `TPM_RC_NV_SPACE`: no room left for another persistent object.
pub const NV_SPACE: u32 = 0x14b;
/// `TPM_EO_EQ`: the index's bytes equal the operand.
const EQUAL: u16 = 0;
/// Room for a session nonce: the largest digest. A session's nonces are as
/// long as its hash's digest.
pub const NONCE: usize = 48;

/// A hash the TPM uses for a PCR bank, a policy, a session and names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hash {
    Sha256,
    Sha384,
}

impl Hash {
    /// The TPM's number for the hash.
    #[must_use]
    pub const fn id(self) -> u16 {
        match self {
            Self::Sha256 => SHA256,
            Self::Sha384 => SHA384,
        }
    }

    /// The hash the TPM numbers `id`, if it is one this library uses.
    #[must_use]
    pub const fn from_id(id: u16) -> Option<Self> {
        match id {
            SHA256 => Some(Self::Sha256),
            SHA384 => Some(Self::Sha384),
            _ => None,
        }
    }

    /// The size of a digest, in bytes.
    #[must_use]
    pub const fn size(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
        }
    }

    #[must_use]
    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => adkos_crypto::sha256(data).to_vec(),
            Self::Sha384 => adkos_crypto::sha384(data).to_vec(),
        }
    }

    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Sha384 => "sha384",
        }
    }
}

/// How a secret is sealed: the hash of its PCR bank, policy, session and
/// names, and the AES key size, 128 or 256 bits, of the primary that wraps it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Profile {
    pub hash: Hash,
    pub aes: u16,
}

#[derive(Debug)]
struct Command(Vec<u8>);

impl Command {
    fn new(sessions: bool, code: u32) -> Self {
        let tag = if sessions { SESSIONS } else { NO_SESSIONS };
        Self(Vec::new()).u16(tag).u32(0).u32(code)
    }

    fn bytes(mut self, bytes: &[u8]) -> Self {
        self.0.extend_from_slice(bytes);
        self
    }

    fn u8(self, value: u8) -> Self {
        self.bytes(&[value])
    }

    fn u16(self, value: u16) -> Self {
        self.bytes(&value.to_be_bytes())
    }

    fn u32(self, value: u32) -> Self {
        self.bytes(&value.to_be_bytes())
    }

    fn sized(self, bytes: &[u8]) -> Self {
        self.u16(u16::try_from(bytes.len()).unwrap_or(0))
            .bytes(bytes)
    }

    fn authorized(self, session: u32) -> Self {
        self.u32(9).u32(session).u16(0).u8(0).u16(0)
    }

    /// An auth area with the session handle, a nonce, `attributes` and an
    /// HMAC over `cp_hash`, keyed with the session key, which ends
    /// in the auth value when there is one.
    fn session_auth(self, session: &Session, nonce: &[u8], attributes: u8, cp_hash: &[u8]) -> Self {
        let proof = hmac(
            session.hash,
            session.key.expose(),
            &[cp_hash, nonce, &session.nonce, &[attributes]],
        );
        let auth = Self(Vec::new())
            .u32(session.handle)
            .sized(nonce)
            .u8(attributes)
            .sized(&proof)
            .0;
        self.u32(u32::try_from(auth.len()).unwrap_or(0))
            .bytes(&auth)
    }

    #[expect(
        clippy::indexing_slicing,
        reason = "every finished command starts with the header Command::new writes"
    )]
    fn finish(mut self) -> Vec<u8> {
        let len = u32::try_from(self.0.len()).unwrap_or(0);
        self.0[2..6].copy_from_slice(&len.to_be_bytes());
        self.0
    }
}

fn selection(hash: Hash) -> [u8; 10] {
    selection_of(hash, &SEALED_PCRS)
}

fn selection_of(hash: Hash, pcrs: &[u32]) -> [u8; 10] {
    let bitmap = pcrs
        .iter()
        .fold(0u32, |bits, pcr| bits | 1 << pcr)
        .to_le_bytes();
    let mut bytes = [0; 10];
    bytes[..4].copy_from_slice(&1u32.to_be_bytes());
    bytes[4..6].copy_from_slice(&hash.id().to_be_bytes());
    bytes[6] = 3;
    bytes[7..].copy_from_slice(&bitmap[..3]);
    bytes
}

/// What a seal requires of the TPM's indexes: the version and floor that the
/// [`RELEASE`] index holds, and that `bit` of the `revocation` index is
/// clear. The key named by that index writes both.
#[derive(Debug, Clone, Copy)]
pub struct Requirement<'a> {
    pub values: (u64, u64),
    pub revocation: revocation::Index<'a>,
    pub bit: u8,
}

impl Requirement<'_> {
    /// The bit of the revocation index, as a blob records it.
    const fn clear(&self) -> revocation::Bit {
        revocation::Bit {
            handle: self.revocation.handle,
            number: self.bit,
        }
    }
}

/// The policy digest of `PolicyPCR` on PCRs 4, 7 and 12 at `measured`, in
/// that order, PCR 13 at `options` (see [`options_pcr`]), PCR 14 as the
/// loader extends it with the release `values`, and PCR 15 at its reset
/// value in the `hash` bank, then [`policy_release`],
/// [`revocation::policy_clear`] and `PolicyAuthValue`; `None` when `required`
/// names a bit no index has.
#[must_use]
pub fn policy(
    hash: Hash,
    measured: &[Vec<u8>; 3],
    options: &[u8],
    required: Requirement<'_>,
) -> Option<Vec<u8>> {
    let zeros = vec![0; hash.size()];
    let loaded = release_pcr(hash, required.values);
    let values = hash.digest(&[&measured.concat()[..], options, &loaded, &zeros].concat());
    let pcrs = hash.digest(
        &[
            &zeros[..],
            &POLICY_PCR.to_be_bytes(),
            &selection(hash),
            &values,
        ]
        .concat(),
    );
    let index = &required.revocation;
    let release = release_policy(hash, &pcrs, index.writer, required.values);
    let clear = index.clear_policy(hash, &release, required.bit)?;
    Some(hash.digest(&[&clear[..], &POLICY_AUTH_VALUE.to_be_bytes()].concat()))
}

/// The policy of a seal to the TPM's indexes, and the format its blob
/// records.
#[derive(Debug, PartialEq, Eq)]
pub struct ReleasePolicy {
    pub digest: Vec<u8>,
    clear: revocation::Bit,
    either: Option<[Vec<u8>; 2]>,
}

impl ReleasePolicy {
    /// The policy of a seal to `required` with PCR 13 at `options`:
    /// [`policy`] with the values the release index holds, or, while a raise
    /// moves it to `raised`, `PolicyOR` of that and [`policy`] with the
    /// raised values, so the seal opens under either until the index is
    /// raised, and then under the raised values alone.
    #[must_use]
    pub fn new(
        hash: Hash,
        measured: &[Vec<u8>; 3],
        options: &[u8],
        required: Requirement<'_>,
        raised: Option<(u64, u64)>,
    ) -> Option<Self> {
        let clear = required.clear();
        let held = policy(hash, measured, options, required)?;
        let Some(raised) = raised else {
            return Some(Self {
                digest: held,
                clear,
                either: None,
            });
        };
        let raised = policy(
            hash,
            measured,
            options,
            Requirement {
                values: raised,
                ..required
            },
        )?;
        Some(Self {
            digest: either_policy(hash, [&held, &raised]),
            clear,
            either: Some([held, raised]),
        })
    }

    /// The digest of each branch the seal opens under: one, or two during a
    /// raise.
    #[must_use]
    pub fn branches(&self) -> Vec<Vec<u8>> {
        match &self.either {
            Some(either) => either.to_vec(),
            None => vec![self.digest.clone()],
        }
    }

    /// The format a blob sealed with this policy records.
    #[must_use]
    pub fn format(&self) -> Format<'_> {
        match &self.either {
            Some([held, raised]) => {
                Format::Either(self.clear, [held.as_slice(), raised.as_slice()])
            }
            None => Format::Release(self.clear),
        }
    }
}

/// The policy digest of `PolicyOR` over `branches`, in that order: the
/// digest is reset to zeros and extended with the command code and every
/// branch digest (TPM 2.0 part 3, 23.6).
#[must_use]
pub fn either_policy(hash: Hash, branches: [&[u8]; 2]) -> Vec<u8> {
    let zeros = vec![0; hash.size()];
    hash.digest(&[&zeros[..], &POLICY_OR.to_be_bytes(), &branches.concat()].concat())
}

/// PCR 13 in the `hash` bank as a sealed boot leaves it: its reset value,
/// or once the loader has extended it with `mark` alone, the mark of the
/// mode the machine was installed in.
#[must_use]
pub fn options_pcr(hash: Hash, mark: Option<&[u8]>) -> Vec<u8> {
    let zeros = vec![0; hash.size()];
    match mark {
        Some(mark) => hash.digest(&[&zeros[..], &hash.digest(mark)].concat()),
        None => zeros,
    }
}

/// PCR 14 in the `hash` bank once the loader has extended it, from its
/// reset value, with the release index holding `values`.
#[must_use]
pub fn release_pcr(hash: Hash, (version, floor): (u64, u64)) -> Vec<u8> {
    let event = hash.digest(&release_bytes(version, floor));
    hash.digest(&[&vec![0; hash.size()][..], &event].concat())
}

/// A record of a measured boot: the identifier of the `hash` bank and the
/// values there of PCR 4, the loader the firmware ran (`manager`), and of
/// PCR 7, the Secure Boot state (`secure`). They are kept apart so that
/// the loader can be compared alone (see [`recorded_manager`]).
#[must_use]
pub fn boot_record(hash: Hash, manager: &[u8], secure: &[u8]) -> Vec<u8> {
    [&hash.id().to_be_bytes()[..], manager, secure].concat()
}

/// The bank a [`boot_record`] was made in and the PCR 4 value it holds;
/// `None` for a record of another length, such as one made before PCR 4
/// was kept apart.
#[must_use]
pub fn recorded_manager(record: &[u8]) -> Option<(Hash, &[u8])> {
    let (id, values) = record.split_first_chunk::<2>()?;
    let hash = Hash::from_id(be::u16(*id))?;
    let (manager, secure) = values.split_at_checked(hash.size())?;
    (secure.len() == hash.size()).then_some((hash, manager))
}

#[must_use]
pub fn startup() -> Vec<u8> {
    Command::new(false, 0x144).u16(CLEAR).finish()
}

/// Tells the TPM that the machine restarts and nothing else uses it before: a
/// TPM that starts again without it may count a wrong guess towards its
/// lockout. Any command after it takes it back.
#[must_use]
pub fn shutdown() -> Vec<u8> {
    Command::new(false, 0x145).u16(CLEAR).finish()
}

#[must_use]
pub fn random(count: u16) -> Vec<u8> {
    Command::new(false, 0x17b).u16(count).finish()
}

/// A primary's template: type, name algorithm, attributes, an empty policy
/// and its [`parameters`].
fn template(profile: Profile) -> Vec<u8> {
    Command(Vec::new())
        .u16(ECC)
        .u16(profile.hash.id())
        .u32(STORAGE)
        .u16(0)
        .bytes(&parameters(profile))
        .0
}

/// The parameters of the storage primary of `profile`: its AES key, mode,
/// scheme and curve.
fn parameters(profile: Profile) -> Vec<u8> {
    Command(Vec::new())
        .u16(AES)
        .u16(profile.aes)
        .u16(CFB)
        .u16(NULL)
        .u16(P256)
        .u16(NULL)
        .0
}

/// Asks whether the TPM can create the storage primary of `profile`, with
/// its AES key size.
#[must_use]
pub fn test_parms(profile: Profile) -> Vec<u8> {
    Command::new(false, TEST_PARMS)
        .u16(ECC)
        .bytes(&parameters(profile))
        .finish()
}

/// Asks for the allocated PCR banks.
#[must_use]
pub fn pcr_banks() -> Vec<u8> {
    Command::new(false, GET_CAPABILITY)
        .u32(CAP_PCRS)
        .u32(0)
        .u32(1)
        .finish()
}

#[must_use]
pub fn primary(profile: Profile) -> Vec<u8> {
    create_primary(OWNER, &Command(template(profile)).u16(0).u16(0).0)
}

/// `TPM2_CreatePrimary` of `public` under `hierarchy`, authorized with its
/// empty auth value.
fn create_primary(hierarchy: u32, public: &[u8]) -> Vec<u8> {
    Command::new(true, CREATE_PRIMARY)
        .u32(hierarchy)
        .authorized(PASSWORD)
        .sized(&[0; 4])
        .sized(public)
        .u16(0)
        .u32(0)
        .finish()
}

/// The entity a command acts on, such as the parent a new object is
/// created under, with its name, and the salted HMAC session that hides the
/// command's first parameter on the bus.
#[expect(
    missing_debug_implementations,
    reason = "it leads to the session's key, which is never printed"
)]
pub struct Authorized<'a> {
    pub handle: u32,
    pub name: &'a [u8],
    pub session: &'a Session,
    pub nonce: &'a [u8],
}

/// Creates an object under `parent` from its sensitive and public areas. The
/// sensitive area, the first parameter, crosses the bus masked with a `KDFa`
/// stream over the session key and both nonces (the decrypt attribute), and
/// the HMAC authorizes the parent's empty auth value.
fn create(parent: &Authorized<'_>, sensitive: &[u8], public: &[u8]) -> Vec<u8> {
    let rest = Command(Vec::new()).sized(public).u16(0).u32(0).0;
    hidden_first(CREATE, parent, sensitive, &rest)
}

/// Command `code` on the entity `on`, authorized with its empty auth value
/// through `on.session`, whose first parameter, the sized `first`, crosses
/// the bus masked with a `KDFa` stream over the session key and both nonces
/// (the decrypt attribute), followed by the parameters `rest`.
fn hidden_first(code: u32, on: &Authorized<'_>, first: &[u8], rest: &[u8]) -> Vec<u8> {
    let session = on.session;
    let mask = kdfa(
        session.hash,
        session.key.expose(),
        b"XOR",
        on.nonce,
        &session.nonce,
        first.len(),
    );
    let masked: Vec<u8> = first
        .iter()
        .zip(mask.expose())
        .map(|(a, b)| a ^ b)
        .collect();
    let parameters = Command(Vec::new()).sized(&masked).bytes(rest).0;
    let cp_hash = session
        .hash
        .digest(&[&code.to_be_bytes()[..], on.name, &parameters].concat());
    Command::new(true, code)
        .u32(on.handle)
        .session_auth(session, on.nonce, DECRYPT, &cp_hash)
        .bytes(&parameters)
        .finish()
}

/// The lockout hierarchy, which sets how the TPM counts wrong auth values.
const LOCKOUT_HIERARCHY: u32 = 0x4000_000a;

/// Sets the TPM's dictionary-attack limits with the lockout hierarchy's
/// empty auth value: `tries` wrong auth values before it refuses, one
/// forgiven every `recovery` seconds, and `lockout_recovery` seconds after a
/// wrong lockout auth value.
#[must_use]
pub fn lockout_parameters(tries: u32, recovery: u32, lockout_recovery: u32) -> Vec<u8> {
    Command::new(true, DICTIONARY_ATTACK_PARAMETERS)
        .u32(LOCKOUT_HIERARCHY)
        .authorized(PASSWORD)
        .u32(tries)
        .u32(recovery)
        .u32(lockout_recovery)
        .finish()
}

/// Gives the lockout hierarchy the auth value `auth` through `session`, a
/// salted HMAC session that hides it on the bus, so no one without it can
/// reset the dictionary-attack counter or change its limits.
#[must_use]
pub fn change_lockout_auth(session: &Session, nonce: &[u8], auth: &[u8]) -> Vec<u8> {
    let name = LOCKOUT_HIERARCHY.to_be_bytes();
    let on = Authorized {
        handle: LOCKOUT_HIERARCHY,
        name: &name,
        session,
        nonce,
    };
    hidden_first(HIERARCHY_CHANGE_AUTH, &on, auth, &[])
}

/// Asks for the TPM's permanent attributes, among them whether the lockout
/// hierarchy has an auth value.
#[must_use]
pub fn permanent() -> Vec<u8> {
    Command::new(false, GET_CAPABILITY)
        .u32(CAP_PROPERTIES)
        .u32(PERMANENT)
        .u32(1)
        .finish()
}

/// Whether the lockout hierarchy has an auth value (`lockoutAuthSet`), from
/// the answer to [`permanent`].
pub fn lockout_owned(response: &[u8]) -> Result<bool, u32> {
    let mut reader = body(response)?;
    reader.u8().ok_or(MALFORMED)?;
    if reader.u32() != Some(CAP_PROPERTIES)
        || reader.u32() != Some(1)
        || reader.u32() != Some(PERMANENT)
    {
        return Err(MALFORMED);
    }
    let attributes = reader.u32().ok_or(MALFORMED)?;
    Ok(attributes & LOCKOUT_AUTH_SET != 0)
}

/// Seals `secret` under `parent` with `policy`, which ends in
/// `PolicyAuthValue`, and the auth value `auth`, named with `hash`.
#[must_use]
pub fn create_sealed(
    parent: &Authorized<'_>,
    secret: &[u8],
    auth: &[u8],
    policy: &[u8],
    hash: Hash,
) -> Vec<u8> {
    let sensitive = sensitive_area(auth, secret);
    let public = Command(Vec::new())
        .u16(KEYED_HASH)
        .u16(hash.id())
        .u32(SEALED)
        .sized(policy)
        .u16(NULL)
        .u16(0)
        .0;
    create(parent, sensitive.expose(), &public)
}

/// An object's sensitive area, its auth value and its data, made in one piece of memory so that
/// growing it leaves no copy behind.
fn sensitive_area(auth: &[u8], data: &[u8]) -> Secret<Vec<u8>> {
    let sizes = size_of::<[u16; 2]>();
    let bytes = auth.len().saturating_add(data.len()).saturating_add(sizes);
    let area = Command(Vec::with_capacity(bytes)).sized(auth).sized(data);
    Secret::new(area.0)
}

/// The public area of a Secure Boot key named with `hash`, up to its modulus:
/// RSA-2048 with the default exponent, signing with RSASSA and SHA-256.
fn signing_template(hash: Hash) -> Vec<u8> {
    Command(Vec::new())
        .u16(RSA)
        .u16(hash.id())
        .u32(SIGNING)
        .u16(0)
        .u16(NULL)
        .u16(RSASSA)
        .u16(SHA256)
        .u16(2048)
        .u32(0)
        .0
}

/// Creates a Secure Boot key under `parent`, used with the auth value `auth`
/// and named with `hash`.
#[must_use]
pub fn create_signing_key(parent: &Authorized<'_>, auth: &[u8], hash: Hash) -> Vec<u8> {
    let sensitive = sensitive_area(auth, &[]);
    let public = Command(signing_template(hash)).u16(0).0;
    create(parent, sensitive.expose(), &public)
}

/// The modulus of a Secure Boot key `object` (its sized private and public
/// areas, as [`created`] answers them) named with `hash`, or `None` when its
/// public area is not one [`create_signing_key`] makes.
#[must_use]
pub fn signing_modulus(object: &[u8], hash: Hash) -> Option<[u8; MODULUS]> {
    let mut reader = Reader(object);
    let (_, public) = reader.object()?;
    let mut unique = Reader(public.strip_prefix(&signing_template(hash)[..])?);
    let modulus = unique.sized()?.try_into().ok()?;
    (reader.0.is_empty() && unique.0.is_empty()).then_some(modulus)
}

/// Whether `key_name`, such as the release index's writer, is the name of
/// the Secure Boot key with `modulus` that [`create_signing_key`] makes,
/// named with the hash `key_name` starts with.
#[must_use]
pub fn names_signing_key(key_name: &[u8], modulus: &[u8; MODULUS]) -> bool {
    name_hash(key_name).is_some_and(|hash| {
        name(hash, &Command(signing_template(hash)).sized(modulus).0) == key_name
    })
}

/// The hash a key name such as the release index's writer starts with.
fn name_hash(key_name: &[u8]) -> Option<Hash> {
    key_name
        .first_chunk()
        .and_then(|id| Hash::from_id(be::u16(*id)))
}

/// `TPM2_EvictControl` with the owner hierarchy's empty password: makes the
/// loaded `object` persistent at [`WRITER_HANDLE`]; answered with
/// [`DEFINED`] while another object holds that handle.
#[must_use]
pub fn persist(object: u32) -> Vec<u8> {
    evict_control(object)
}

/// `TPM2_EvictControl` that removes the persistent object at
/// [`WRITER_HANDLE`], with the owner hierarchy's empty password.
#[must_use]
pub fn evict() -> Vec<u8> {
    evict_control(WRITER_HANDLE)
}

fn evict_control(object: u32) -> Vec<u8> {
    Command::new(true, EVICT_CONTROL)
        .u32(OWNER)
        .u32(object)
        .authorized(PASSWORD)
        .u32(WRITER_HANDLE)
        .finish()
}

/// `TPM2_ReadPublic` of the object at `handle`, which needs no auth value.
#[must_use]
pub fn read_public(handle: u32) -> Vec<u8> {
    Command::new(false, READ_PUBLIC).u32(handle).finish()
}

/// The modulus of the Secure Boot key in an answer to [`read_public`], when
/// its public area is one [`create_signing_key`] makes and its name,
/// computed from that area rather than taken from the answer, is
/// `key_name`.
#[must_use]
pub fn public_signing_key(response: &[u8], key_name: &[u8]) -> Option<[u8; MODULUS]> {
    let hash = name_hash(key_name)?;
    let public = body(response).ok()?.sized()?;
    let mut unique = Reader(public.strip_prefix(&signing_template(hash)[..])?);
    let modulus = unique.sized()?.try_into().ok()?;
    (unique.0.is_empty() && name(hash, public) == key_name).then_some(modulus)
}

#[must_use]
pub fn load(parent: u32, sealed: &[u8]) -> Option<Vec<u8>> {
    let mut reader = Reader(sealed);
    reader.sized()?;
    reader.sized()?;
    reader.0.is_empty().then(|| {
        Command::new(true, LOAD)
            .u32(parent)
            .authorized(PASSWORD)
            .bytes(sealed)
            .finish()
    })
}

/// A policy session on `hash` salted to `key` with the ECDH share `share`,
/// whose responses can be encrypted with the session key.
#[must_use]
pub fn session(key: u32, nonce: &[u8], share: &[u8; 64], hash: Hash) -> Vec<u8> {
    start_session(key, nonce, share, hash, POLICY)
}

/// An HMAC session on `hash` salted to `key` with the ECDH share `share`,
/// which authorizes a command and hides its first parameter.
#[must_use]
pub fn hmac_session(key: u32, nonce: &[u8], share: &[u8; 64], hash: Hash) -> Vec<u8> {
    start_session(key, nonce, share, hash, HMAC_SESSION)
}

fn start_session(key: u32, nonce: &[u8], share: &[u8; 64], hash: Hash, kind: u8) -> Vec<u8> {
    let point = Command(Vec::new())
        .sized(&share[..32])
        .sized(&share[32..])
        .0;
    Command::new(false, START_AUTH_SESSION)
        .u32(key)
        .u32(NOBODY)
        .sized(nonce)
        .sized(&point)
        .u8(kind)
        .u16(XOR)
        .u16(hash.id())
        .u16(hash.id())
        .finish()
}

/// `PolicyPCR` on [`SEALED_PCRS`].
#[must_use]
pub fn policy_pcr(session: u32, hash: Hash) -> Vec<u8> {
    Command::new(false, POLICY_PCR)
        .u32(session)
        .u16(0)
        .bytes(&selection_of(hash, &SEALED_PCRS))
        .finish()
}

/// `PolicyOR` in the policy session `session` over the `branches` an
/// [`Format::Either`] seal records: the TPM takes it only when the digest
/// the session has reached is one of them.
#[must_use]
pub fn policy_or(session: u32, branches: [&[u8]; 2]) -> Vec<u8> {
    branches
        .iter()
        .fold(
            Command::new(false, POLICY_OR).u32(session).u32(2),
            |command, branch| command.sized(branch),
        )
        .finish()
}

/// Makes the policy require the HMAC of the object's (empty) auth value, so
/// the TPM checks the HMAC of the unseal command and its attributes.
#[must_use]
pub fn policy_auth_value(session: u32) -> Vec<u8> {
    Command::new(false, POLICY_AUTH_VALUE).u32(session).finish()
}

/// A started session: its handle, hash, key and the TPM's latest nonce.
#[expect(
    missing_debug_implementations,
    reason = "it holds the session's key, which is never printed"
)]
pub struct Session {
    pub handle: u32,
    pub hash: Hash,
    /// Followed by the auth value of the entity it is used on (see [`with_auth`]).
    pub key: Secret<Vec<u8>>,
    pub nonce: Vec<u8>,
}

/// `session` keyed for an entity whose auth value is `auth`: the HMAC and
/// the parameter masks use the session key followed by the auth value, with
/// its trailing zero bytes removed as the TPM removes them.
#[must_use]
pub fn with_auth(session: &Session, auth: &[u8]) -> Session {
    let mut used = auth;
    while let [rest @ .., 0] = used {
        used = rest;
    }
    Session {
        handle: session.handle,
        hash: session.hash,
        key: Secret::new([session.key.expose(), used].concat()),
        nonce: session.nonce.clone(),
    }
}

/// Unseals `item`, named `name`, through `session`, asking for the answer
/// encrypted, with an HMAC that covers the request to encrypt.
#[must_use]
pub fn unseal(item: u32, name: &[u8], session: &Session, nonce: &[u8]) -> Vec<u8> {
    let cp_hash = session
        .hash
        .digest(&[&UNSEAL.to_be_bytes()[..], name].concat());
    Command::new(true, UNSEAL)
        .u32(item)
        .session_auth(session, nonce, ENCRYPT, &cp_hash)
        .finish()
}

/// Extends PCR 15 in each of `banks` with the digest of `event`.
#[must_use]
pub fn extend(banks: &[Hash], event: &[u8]) -> Vec<u8> {
    let count = u32::try_from(banks.len()).unwrap_or(0);
    banks
        .iter()
        .fold(
            Command::new(true, 0x182)
                .u32(PCR)
                .authorized(PASSWORD)
                .u32(count),
            |command, hash| command.u16(hash.id()).bytes(&hash.digest(event)),
        )
        .finish()
}

#[must_use]
pub fn read_pcrs(hash: Hash) -> Vec<u8> {
    Command::new(false, PCR_READ)
        .bytes(&selection(hash))
        .finish()
}

#[must_use]
pub fn flush(handle: u32) -> Vec<u8> {
    Command::new(false, 0x165).u32(handle).finish()
}

fn counter_public() -> Vec<u8> {
    Command(Vec::new())
        .u32(COUNTER)
        .u16(SHA256)
        .u32(COUNTER_ATTRIBUTES)
        .u16(0)
        .u16(8)
        .0
}

/// Defines the boot counter under the owner hierarchy: a counter that only
/// grows, incremented and read with its empty password, and never orderly,
/// so a power loss cannot make it jump.
#[must_use]
pub fn define_counter() -> Vec<u8> {
    define_space(&counter_public())
}

#[must_use]
pub fn read_counter_public() -> Vec<u8> {
    Command::new(false, NV_READ_PUBLIC).u32(COUNTER).finish()
}

#[must_use]
pub fn increment_counter() -> Vec<u8> {
    Command::new(true, NV_INCREMENT)
        .u32(COUNTER)
        .u32(COUNTER)
        .authorized(PASSWORD)
        .finish()
}

/// Reads the boot counter with its empty auth value and nothing to show that
/// the value came from the TPM, which only timing the read can do without.
#[must_use]
pub fn read_counter_unproven() -> Vec<u8> {
    Command::new(true, NV_READ)
        .u32(COUNTER)
        .u32(COUNTER)
        .authorized(PASSWORD)
        .u16(8)
        .u16(0)
        .finish()
}

/// Reads the boot counter with its empty auth value through `session`, a
/// salted HMAC session, so that [`counter_value`] can check that the value
/// came from the TPM.
#[must_use]
pub fn read_counter(session: &Session, nonce: &[u8]) -> Vec<u8> {
    let name = counter_name();
    nv_read((COUNTER, &name), (COUNTER, &name), 8, session, nonce)
}

/// `TPM2_NV_Read` of `size` bytes of `index`, authorized as `by` through
/// `session`, a salted HMAC session with an empty auth value; each handle
/// comes with its name, which the HMAC covers.
fn nv_read(
    by: (u32, &[u8]),
    index: (u32, &[u8]),
    size: u16,
    session: &Session,
    nonce: &[u8],
) -> Vec<u8> {
    let parameters = Command(Vec::new()).u16(size).u16(0).0;
    let cp_hash = session
        .hash
        .digest(&[&NV_READ.to_be_bytes()[..], by.1, index.1, &parameters].concat());
    Command::new(true, NV_READ)
        .u32(by.0)
        .u32(index.0)
        .session_auth(session, nonce, 0, &cp_hash)
        .bytes(&parameters)
        .finish()
}

/// `TPM2_NV_DefineSpace` of `public` under the owner hierarchy, with an
/// empty auth value for the index and the owner's empty password.
fn define_space(public: &[u8]) -> Vec<u8> {
    Command::new(true, NV_DEFINE_SPACE)
        .u32(OWNER)
        .authorized(PASSWORD)
        .u16(0)
        .sized(public)
        .finish()
}

/// The boot counter's name once written: its public area hashes with
/// SHA-256, with `TPMA_NV_WRITTEN` set.
fn counter_name() -> Vec<u8> {
    written_name(counter_public())
}

/// The policy that writes the [`RELEASE`] index: `PolicySecret` with the
/// key named `writer`, whose auth value only the machine knows, so an index
/// someone defines again in its place, with the same name, cannot be
/// written by them.
#[must_use]
pub fn writer_policy(writer: &[u8]) -> Vec<u8> {
    secret_policy(writer, &[])
}

/// The digest of a policy of only `PolicySecret` with the key named `writer`
/// and the `policyRef` `reference`.
fn secret_policy(writer: &[u8], reference: &[u8]) -> Vec<u8> {
    let zeros = [0; 32];
    let secret = RELEASE_HASH.digest(&[&zeros[..], &POLICY_SECRET.to_be_bytes(), writer].concat());
    RELEASE_HASH.digest(&[&secret[..], reference].concat())
}

/// The public area of the [`RELEASE`] index written with `writer`'s
/// [`writer_policy`], before it is first written.
fn release_public(writer: &[u8]) -> Vec<u8> {
    Command(Vec::new())
        .u32(RELEASE)
        .u16(RELEASE_HASH.id())
        .u32(RELEASE_ATTRIBUTES)
        .sized(&writer_policy(writer))
        .u16(RELEASE_SIZE)
        .0
}

/// The name of the [`RELEASE`] index written with `writer`: before its
/// first write, and once `written`, when `TPMA_NV_WRITTEN` is set.
#[must_use]
pub fn release_name(writer: &[u8], written: bool) -> Vec<u8> {
    let public = release_public(writer);
    if written {
        written_name(public)
    } else {
        name(Hash::Sha256, &public)
    }
}

/// The public area of the index `public` once written, with
/// `TPMA_NV_WRITTEN` set.
fn written(mut public: Vec<u8>) -> Vec<u8> {
    if let Some(attributes) = public.get_mut(6..).and_then(<[u8]>::first_chunk_mut) {
        *attributes = (be::u32(*attributes) | WRITTEN).to_be_bytes();
    }
    public
}

/// The name of the index `public` once written.
fn written_name(public: Vec<u8>) -> Vec<u8> {
    name(Hash::Sha256, &written(public))
}

/// Defines the [`RELEASE`] index under the owner hierarchy, written only
/// with `writer`'s [`writer_policy`] and read with the owner's empty auth.
#[must_use]
pub fn define_release(writer: &[u8]) -> Vec<u8> {
    define_space(&release_public(writer))
}

/// Deletes the [`RELEASE`] index with the owner's empty password, so it can
/// be defined again for a new writer.
#[must_use]
pub fn undefine_release() -> Vec<u8> {
    undefine_space(RELEASE)
}

/// `TPM2_NV_UndefineSpace` of `index` with the owner's empty password.
fn undefine_space(index: u32) -> Vec<u8> {
    Command::new(true, NV_UNDEFINE_SPACE)
        .u32(OWNER)
        .u32(index)
        .authorized(PASSWORD)
        .finish()
}

/// `TPM2_Sign` of the SHA-256 `digest` with the Secure Boot key `key`,
/// named `name`, through `session`, a salted HMAC session keyed with the
/// session key followed by the key's auth value. The key signs with its own
/// scheme, RSASSA-PKCS1-v1_5 with SHA-256, and being unrestricted needs no
/// ticket.
#[must_use]
pub fn sign(
    (key, name): (u32, &[u8]),
    digest: &[u8; 32],
    session: &Session,
    nonce: &[u8],
) -> Vec<u8> {
    let parameters = Command(Vec::new())
        .sized(digest)
        .u16(NULL)
        .u16(HASHCHECK)
        .u32(NOBODY)
        .u16(0)
        .0;
    let cp_hash = session
        .hash
        .digest(&[&SIGN.to_be_bytes()[..], name, &parameters].concat());
    Command::new(true, SIGN)
        .u32(key)
        .session_auth(session, nonce, 0, &cp_hash)
        .bytes(&parameters)
        .finish()
}

/// The RSASSA signature with SHA-256 in an answer to [`sign`], once the
/// response HMAC proves it came from the TPM.
pub fn signature(response: &[u8], session: &Session, nonce: &[u8]) -> Result<[u8; MODULUS], u32> {
    let (parameters, _, _) = authenticated(response, SIGN, session, nonce)?;
    let mut fields = Reader(parameters);
    if fields.u16() != Some(RSASSA) || fields.u16() != Some(SHA256) {
        return Err(MALFORMED);
    }
    let signature = fields.sized().ok_or(MALFORMED)?;
    if !fields.0.is_empty() {
        return Err(MALFORMED);
    }
    signature.try_into().map_err(|_| MALFORMED)
}

/// How long a proof of [`policy_secret`] holds, in seconds of the TPM's clock
/// from the start of its policy session: enough for the few commands up to its write.
const PROOF_SECONDS: u32 = 60;

/// A command that writes an NV index whose policy is `PolicySecret` of its
/// writer key: [`policy_secret`] proves that key for this command alone, and
/// [`Self::command`] then runs it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexWrite {
    code: u32,
    index: u32,
    /// The index's name, which its first write changes.
    name: Vec<u8>,
    parameters: Vec<u8>,
}

impl IndexWrite {
    fn cp_hash(&self) -> Vec<u8> {
        RELEASE_HASH.digest(
            &[
                &self.code.to_be_bytes()[..],
                &self.name,
                &self.name,
                &self.parameters,
            ]
            .concat(),
        )
    }

    /// The command through `session`, a salted policy session on
    /// [`RELEASE_HASH`] that has run [`policy_secret`] for it.
    #[must_use]
    pub fn command(&self, session: &Session, nonce: &[u8]) -> Vec<u8> {
        Command::new(true, self.code)
            .u32(self.index)
            .u32(self.index)
            .session_auth(session, nonce, 0, &self.cp_hash())
            .bytes(&self.parameters)
            .finish()
    }

    /// Checks the answer to [`Self::command`] by its HMAC.
    pub fn done(&self, response: &[u8], session: &Session, nonce: &[u8]) -> Result<(), u32> {
        let (parameters, _, _) = authenticated(response, self.code, session, nonce)?;
        parameters.is_empty().then_some(()).ok_or(MALFORMED)
    }
}

/// `PolicySecret` with the key `key`, named `name`, in the policy session
/// `policy`, with the `policyRef` `reference`, empty for the release index:
/// the key's auth value is proved through `session`, a salted HMAC
/// session on [`RELEASE_HASH`] keyed with the session key followed by that
/// auth value. The proof holds only for `write`, for a minute of the TPM's
/// clock from the start of `policy` and never past a power off: a device on
/// the TPM's bus that puts another session in place of `policy` can run no
/// other command with it, nor keep it past that minute.
#[must_use]
pub fn policy_secret(
    (key, name): (u32, &[u8]),
    (policy, reference): (&Session, &[u8]),
    write: &IndexWrite,
    session: &Session,
    nonce: &[u8],
) -> Vec<u8> {
    let parameters = Command(Vec::new())
        .sized(&policy.nonce)
        .sized(&write.cp_hash())
        .sized(reference)
        .u32(PROOF_SECONDS)
        .0;
    let cp_hash = session.hash.digest(
        &[
            &POLICY_SECRET.to_be_bytes()[..],
            name,
            &policy.handle.to_be_bytes(),
            &parameters,
        ]
        .concat(),
    );
    Command::new(true, POLICY_SECRET)
        .u32(key)
        .u32(policy.handle)
        .session_auth(session, nonce, 0, &cp_hash)
        .bytes(&parameters)
        .finish()
}

/// Writes `version` and `floor` to the [`RELEASE`] index of `writer`;
/// `written` tells whether it was written before, which changes its name.
#[must_use]
pub fn write_release(writer: &[u8], written: bool, (version, floor): (u64, u64)) -> IndexWrite {
    IndexWrite {
        code: NV_WRITE,
        index: RELEASE,
        name: release_name(writer, written),
        parameters: Command(Vec::new())
            .sized(&release_bytes(version, floor))
            .u16(0)
            .0,
    }
}

/// Reads the written [`RELEASE`] index, written with `writer`, with the
/// owner hierarchy's empty auth value through `session`, a salted HMAC
/// session, so that [`release_values`] can check that the values came from
/// the TPM.
#[must_use]
pub fn read_release(writer: &[u8], session: &Session, nonce: &[u8]) -> Vec<u8> {
    let owner = OWNER.to_be_bytes();
    let name = release_name(writer, true);
    nv_read(
        (OWNER, &owner),
        (RELEASE, &name),
        RELEASE_SIZE,
        session,
        nonce,
    )
}

/// Requires in the policy session `session` that the [`RELEASE`] index holds
/// exactly `version` and `floor`, read with the owner hierarchy's empty
/// auth value.
#[must_use]
pub fn policy_release(session: u32, (version, floor): (u64, u64)) -> Vec<u8> {
    policy_nv(session, RELEASE, &release_bytes(version, floor), EQUAL)
}

/// `PolicyNV` in the policy session `session`: `index`, read with the owner
/// hierarchy's empty auth value, must compare to `operand` as `operation`
/// says.
fn policy_nv(session: u32, index: u32, operand: &[u8], operation: u16) -> Vec<u8> {
    Command::new(true, POLICY_NV)
        .u32(OWNER)
        .u32(index)
        .u32(session)
        .authorized(PASSWORD)
        .sized(operand)
        .u16(0)
        .u16(operation)
        .finish()
}

/// `digest` extended with [`policy_release`] for `version` and `floor`, on
/// the index written with `writer`.
#[must_use]
pub fn release_policy(
    hash: Hash,
    digest: &[u8],
    writer: &[u8],
    (version, floor): (u64, u64),
) -> Vec<u8> {
    let name = release_name(writer, true);
    nv_policy(hash, digest, &name, &release_bytes(version, floor), EQUAL)
}

/// `digest` extended with [`policy_nv`] on the index named `name`.
fn nv_policy(hash: Hash, digest: &[u8], name: &[u8], operand: &[u8], operation: u16) -> Vec<u8> {
    let compared = Command(Vec::new()).bytes(operand).u16(0).u16(operation).0;
    hash.digest(
        &[
            digest,
            &POLICY_NV.to_be_bytes(),
            &hash.digest(&compared),
            name,
        ]
        .concat(),
    )
}

/// The [`RELEASE`] index's contents: `version`, then `floor`.
fn release_bytes(version: u64, floor: u64) -> [u8; 16] {
    let mut bytes = [0; 16];
    let (first, second) = bytes.split_at_mut(8);
    first.copy_from_slice(&version.to_be_bytes());
    second.copy_from_slice(&floor.to_be_bytes());
    bytes
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(taken)
    }

    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (taken, rest) = self.0.split_first_chunk()?;
        self.0 = rest;
        Some(*taken)
    }

    fn u8(&mut self) -> Option<u8> {
        self.array().map(|[byte]| byte)
    }

    fn u16(&mut self) -> Option<u16> {
        self.array().map(be::u16)
    }

    fn u32(&mut self) -> Option<u32> {
        self.array().map(be::u32)
    }

    fn sized(&mut self) -> Option<&'a [u8]> {
        let len = self.u16()?;
        self.take(usize::from(len))
    }

    /// A sealed object, its sized private and public areas, as one slice;
    /// and its public area.
    #[expect(
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        reason = "a reader only moves forward, so what is left is the end of where it started"
    )]
    fn object(&mut self) -> Option<(&'a [u8], &'a [u8])> {
        let start = self.0;
        self.sized()?;
        let public = self.sized()?;
        Some((&start[..start.len() - self.0.len()], public))
    }
}

#[must_use]
pub fn expected_len(header: &[u8]) -> Option<usize> {
    let mut reader = Reader(header.get(2..6)?);
    let len = usize::try_from(reader.u32()?).ok()?;
    (len >= HEADER).then_some(len)
}

fn body(response: &[u8]) -> Result<Reader<'_>, u32> {
    let mut reader = Reader(response);
    reader.take(2).ok_or(MALFORMED)?;
    let len = reader.u32().ok_or(MALFORMED)?;
    let code = reader.u32().ok_or(MALFORMED)?;
    if usize::try_from(len).ok() != Some(response.len()) {
        return Err(MALFORMED);
    }
    if code == 0 { Ok(reader) } else { Err(code) }
}

/// Whether `code` answers an `NV_Read` of an index that does not exist
/// (`TPM_RC_HANDLE` on the index) or was never written
/// (`TPM_RC_NV_UNINITIALIZED`).
#[must_use]
pub fn index_missing(code: u32) -> bool {
    matches!(code, 0x28b | 0x14a)
}

/// Whether `code` is `TPM_RC_POLICY_FAIL`, for any session: the policy no
/// longer holds, as after PCR 15 has been extended.
#[must_use]
pub const fn policy_failed(code: u32) -> bool {
    code & 0xbf == 0x9d
}

/// Whether `code` is `TPM_RC_VALUE` for a parameter, as [`policy_or`] is
/// answered when the session's digest is none of the branches: the policy
/// does not hold, as after PCR 15 has been extended.
#[must_use]
pub const fn no_branch_held(code: u32) -> bool {
    code & 0xbf == 0x84
}

/// Whether `code` is `TPM_RC_AUTH_FAIL`, for any session: the auth value was
/// wrong, which counts towards the TPM's lockout.
#[must_use]
pub const fn wrong_auth(code: u32) -> bool {
    code & 0xbf == 0x8e
}

/// Whether `code` refuses a session's HMAC, for any session: the
/// `TPM_RC_AUTH_FAIL` of [`wrong_auth`], or `TPM_RC_BAD_AUTH`, which an
/// object outside the lockout, as the owner hierarchy, answers. The HMAC
/// covers the names of the command's handles, so an index named otherwise
/// than the caller expects is refused this way too.
#[must_use]
pub const fn refused_auth(code: u32) -> bool {
    wrong_auth(code) || code & 0xbf == 0xa2
}

/// `TPM_RC_LOCKOUT`: too many wrong auth values, so the TPM refuses every
/// object whose failures it counts until its lockout recovery time passes.
pub const LOCKOUT: u32 = 0x921;
/// `TPM_RC_RETRY`: the TPM did not run the command and asks for it again.
pub const RETRY: u32 = 0x922;

pub fn done(response: &[u8]) -> Result<(), u32> {
    body(response).map(drop)
}

pub fn handle(response: &[u8]) -> Result<u32, u32> {
    body(response)?.u32().ok_or(MALFORMED)
}

/// The most bytes one `GetRandom` asks for: a SHA-256 digest, which every
/// TPM returns at once.
pub const RANDOM_CHUNK: usize = 32;

/// Why [`mix_random`] stopped.
#[derive(Debug, PartialEq, Eq)]
pub enum RandomError<E> {
    /// Sending the command failed.
    Call(E),
    /// The TPM refused, or answered with another number of bytes than asked.
    Answer(u32),
}

/// Mixes TPM randomness into every byte of `into` by XOR, so the result is
/// as strong as the stronger of the two sources. `call` sends a command to
/// the TPM and returns its response; each command asks for at most
/// [`RANDOM_CHUNK`] bytes. On an error `into` may be partly mixed, so the
/// caller drops it.
pub fn mix_random<E>(
    into: &mut [u8],
    mut call: impl FnMut(&[u8]) -> Result<Vec<u8>, E>,
) -> Result<(), RandomError<E>> {
    for chunk in into.chunks_mut(RANDOM_CHUNK) {
        let count = u16::try_from(chunk.len()).map_err(|_| RandomError::Answer(MALFORMED))?;
        let response = call(&random(count)).map_err(RandomError::Call)?;
        let bytes = random_answer(&response, chunk.len()).map_err(RandomError::Answer)?;
        chunk
            .iter_mut()
            .zip(bytes)
            .for_each(|(byte, mixed)| *byte ^= mixed);
    }
    Ok(())
}

/// The `count` random bytes of a `GetRandom` response, with nothing after them.
fn random_answer(response: &[u8], count: usize) -> Result<&[u8], u32> {
    let mut reader = body(response)?;
    let bytes = reader.sized().ok_or(MALFORMED)?;
    if bytes.len() != count || !reader.0.is_empty() {
        return Err(MALFORMED);
    }
    Ok(bytes)
}

/// The allocated banks, among SHA-256 and SHA-384, that hold every PCR of
/// the policy.
pub fn banks(response: &[u8]) -> Result<Vec<Hash>, u32> {
    let mut reader = body(response)?;
    reader.u8().ok_or(MALFORMED)?;
    if reader.u32() != Some(CAP_PCRS) {
        return Err(MALFORMED);
    }
    let count = reader.u32().ok_or(MALFORMED)?;
    let mut banks = Vec::new();
    for _ in 0..count {
        let id = reader.u16().ok_or(MALFORMED)?;
        let size = reader.u8().ok_or(MALFORMED)?;
        let select = reader.take(usize::from(size)).ok_or(MALFORMED)?;
        let holds = |pcr: u32| {
            select
                .get(pcr as usize / 8)
                .is_some_and(|byte| byte & 1 << (pcr % 8) != 0)
        };
        if let Some(hash) = Hash::from_id(id).filter(|_| SEALED_PCRS.iter().all(|&pcr| holds(pcr)))
        {
            banks.push(hash);
        }
    }
    Ok(banks)
}

/// The created object, its sized private and public areas, once the
/// response HMAC proves it came from the TPM.
pub fn created<'r>(response: &'r [u8], session: &Session, nonce: &[u8]) -> Result<&'r [u8], u32> {
    let (parameters, _, _) = authenticated(response, CREATE, session, nonce)?;
    let (object, _) = Reader(parameters).object().ok_or(MALFORMED)?;
    Ok(object)
}

/// Checks the answer to [`change_lockout_auth`] by its HMAC, keyed with
/// `session` as [`with_auth`] makes it for the new auth value.
pub fn lockout_changed(response: &[u8], session: &Session, nonce: &[u8]) -> Result<(), u32> {
    authenticated(response, HIERARCHY_CHANGE_AUTH, session, nonce).map(drop)
}

/// The response parameters of `code`, the TPM's new nonce and the session
/// attributes, once the response HMAC, keyed with `session`'s key, proves they came from the TPM.
fn authenticated<'r>(
    response: &'r [u8],
    code: u32,
    session: &Session,
    nonce: &[u8],
) -> Result<(&'r [u8], &'r [u8], u8), u32> {
    let mut reader = body(response)?;
    if response.first_chunk() != Some(&SESSIONS.to_be_bytes()) {
        return Err(MALFORMED);
    }
    let len = usize::try_from(reader.u32().ok_or(MALFORMED)?).map_err(|_| MALFORMED)?;
    let parameters = reader.take(len).ok_or(MALFORMED)?;
    let fresh = reader.sized().ok_or(MALFORMED)?;
    let attributes = reader.u8().ok_or(MALFORMED)?;
    let proof = reader.sized().ok_or(MALFORMED)?;
    if !reader.0.is_empty() {
        return Err(MALFORMED);
    }
    let hash = session.hash;
    let rp_hash = hash.digest(&[&0u32.to_be_bytes()[..], &code.to_be_bytes(), parameters].concat());
    let expected = hmac(
        hash,
        session.key.expose(),
        &[&rp_hash, fresh, nonce, &[attributes]],
    );
    if !adkos_crypto::same_bytes(&expected, proof) {
        return Err(MALFORMED);
    }
    Ok((parameters, fresh, attributes))
}

/// The values of [`SEALED_PCRS`] in the `hash` bank, in that order.
pub fn pcr_values(response: &[u8], hash: Hash) -> Result<[Vec<u8>; 6], u32> {
    let mut reader = body(response)?;
    reader.u32().ok_or(MALFORMED)?;
    if reader.take(selection(hash).len()) != Some(&selection(hash)[..]) || reader.u32() != Some(6) {
        return Err(MALFORMED);
    }
    let mut value = || {
        reader
            .sized()
            .filter(|bytes| bytes.len() == hash.size())
            .map(Vec::from)
            .ok_or(MALFORMED)
    };
    Ok([value()?, value()?, value()?, value()?, value()?, value()?])
}

/// The unsealed data, once the response HMAC proves it came encrypted from the
/// TPM, decrypted with the session key: the TPM masks it with a `KDFa` stream
/// over its new nonce and the caller's.
pub fn unsealed(response: &[u8], session: &Session, nonce: &[u8]) -> Result<Secret<Vec<u8>>, u32> {
    let (parameters, fresh, attributes) = authenticated(response, UNSEAL, session, nonce)?;
    let mut fields = Reader(parameters);
    let data = fields.sized().ok_or(MALFORMED)?;
    if !fields.0.is_empty() || attributes & ENCRYPT == 0 {
        return Err(MALFORMED);
    }
    let mask = kdfa(
        session.hash,
        session.key.expose(),
        b"XOR",
        fresh,
        nonce,
        data.len(),
    );
    let plain = data.iter().zip(mask.expose());
    Ok(Secret::new(plain.map(|(byte, mask)| byte ^ mask).collect()))
}

/// The storage primary key as created: its handle, name algorithm, name and
/// public point.
#[derive(Debug, PartialEq, Eq)]
pub struct Primary {
    pub handle: u32,
    /// The primary's name algorithm, which a session salted to it derives
    /// its salt with.
    pub hash: Hash,
    pub name: Vec<u8>,
    pub point: [u8; 64],
}

/// The primary created from the template of `profile`.
pub fn primary_key(response: &[u8], profile: Profile) -> Result<Primary, u32> {
    created_primary(response, &template(profile), profile.hash)
}

/// The primary in the answer to `TPM2_CreatePrimary`, once its public area
/// is `template` followed by a point, named with `hash`.
fn created_primary(response: &[u8], template: &[u8], hash: Hash) -> Result<Primary, u32> {
    let mut reader = body(response)?;
    let handle = reader.u32().ok_or(MALFORMED)?;
    reader.u32().ok_or(MALFORMED)?;
    let area = reader.sized().ok_or(MALFORMED)?;
    let mut unique = Reader(area.strip_prefix(template).ok_or(MALFORMED)?);
    let mut point = [0; 64];
    for half in point.as_chunks_mut::<32>().0 {
        let coordinate = unique.sized().filter(|x| x.len() <= 32).ok_or(MALFORMED)?;
        for (to, from) in half.iter_mut().rev().zip(coordinate.iter().rev()) {
            *to = *from;
        }
    }
    if !unique.0.is_empty() {
        return Err(MALFORMED);
    }
    Ok(Primary {
        handle,
        hash,
        name: name(hash, area),
        point,
    })
}

/// The ECDH share to send and the salt it carries, from an ephemeral secret
/// and the point of a primary named with `hash` (`KDFe`, TPM 2.0 part 1,
/// annex C.6.1). `None` when the secret is out of range or the point is not
/// on the curve.
#[must_use]
pub fn salt(
    hash: Hash,
    ephemeral: &[u8; 32],
    point: &[u8; 64],
) -> Option<([u8; 64], Secret<Vec<u8>>)> {
    kdfe(hash, b"SECRET\0", ephemeral, point)
}

/// The ECDH share of `ephemeral` and one `hash` digest of `KDFe` (TPM 2.0
/// part 1, annex C.6.1) with `label`, its terminating zero included, over
/// the secret it shares with `point`. `None` when the secret is out of
/// range or the point is not on the curve.
fn kdfe(
    hash: Hash,
    label: &[u8],
    ephemeral: &[u8; 32],
    point: &[u8; 64],
) -> Option<([u8; 64], Secret<Vec<u8>>)> {
    let share = adkos_crypto::p256_public(ephemeral)?;
    let shared = Secret::new(adkos_crypto::p256_shared(ephemeral, point)?);
    let input = Secret::new(
        [
            &1u32.to_be_bytes()[..],
            shared.expose(),
            label,
            &share[..32],
            &point[..32],
        ]
        .concat(),
    );
    Some((share, Secret::new(hash.digest(input.expose()))))
}

/// The handle and the TPM's nonce from the start of a session on `hash`. The
/// answer is not authenticated, so a nonce of any other length than a digest
/// is refused: with an empty one, [`policy_secret`] would be tied to no
/// session and its time would count from the TPM's power on.
pub fn started(response: &[u8], hash: Hash) -> Result<(u32, &[u8]), u32> {
    let mut reader = body(response)?;
    let handle = reader.u32().ok_or(MALFORMED)?;
    let nonce = reader.sized().filter(|nonce| nonce.len() == hash.size());
    Ok((handle, nonce.ok_or(MALFORMED)?))
}

#[must_use]
pub fn session_key(hash: Hash, salt: &[u8], tpm: &[u8], caller: &[u8]) -> Secret<Vec<u8>> {
    kdfa(hash, salt, b"ATH", tpm, caller, hash.size())
}

/// The sealed blob: the profile, the sealed object and the name of its
/// primary, checked on release, then for a seal a format byte and the bit it
/// needs clear, followed for [`Format::Either`] by its branches.
#[must_use]
pub fn pin(profile: Profile, object: &[u8], name: &[u8], format: Format<'_>) -> Vec<u8> {
    let blob = Command(Vec::new())
        .u16(profile.hash.id())
        .u16(profile.aes)
        .bytes(object)
        .sized(name);
    match format {
        Format::Key => blob.0,
        Format::Release(clear) => seal_format(blob, RELEASE_FORMAT, clear).0,
        Format::Either(clear, branches) => {
            seal_format(blob, EITHER_FORMAT, clear)
                .bytes(&branches.concat())
                .0
        }
    }
}

fn seal_format(blob: Command, format: u8, clear: revocation::Bit) -> Command {
    blob.u8(format).u32(clear.handle).u8(clear.number)
}

/// The byte that starts the format of a seal.
const RELEASE_FORMAT: u8 = 1;
/// The byte that starts the format of a seal made during a raise.
const EITHER_FORMAT: u8 = 2;

/// What a blob holds: a Secure Boot key, or a seal and what its policy
/// holds besides its PCRs. The format is read from the blob, which anyone
/// who can write the disk can change; a changed format, bit or branch only
/// makes the TPM's policy fail. Seals made in older formats, without an auth
/// value or the release index, are not read: such a disk is installed
/// again (see `docs/installer.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format<'a> {
    /// A Secure Boot key, used with its auth value alone.
    Key,
    /// The auth value, the release index and the clear bit (see [`policy`]).
    Release(revocation::Bit),
    /// Sealed during a raise of the release index: [`policy`] with the
    /// values the index held, or with the raised values, joined by
    /// `PolicyOR` (see [`ReleasePolicy`]), and the digests of both, in
    /// that order, which [`policy_or`] names on release.
    Either(revocation::Bit, [&'a [u8]; 2]),
}

/// A sealed blob, or a Secure Boot key's, read back: its profile, the object
/// with its own name, and the pinned name of its primary.
#[derive(Debug, PartialEq, Eq)]
pub struct Sealed<'a> {
    pub profile: Profile,
    pub object: &'a [u8],
    pub name: Vec<u8>,
    pub pinned: &'a [u8],
    pub format: Format<'a>,
}

#[must_use]
pub fn unpin(blob: &[u8]) -> Option<Sealed<'_>> {
    let mut reader = Reader(blob);
    let hash = Hash::from_id(reader.u16()?)?;
    let aes = reader.u16().filter(|bits| matches!(bits, 128 | 256))?;
    let (object, public) = reader.object()?;
    let attributes = Reader(public.get(4..)?).u32()?;
    let pinned = reader.sized().filter(|pinned| {
        pinned.split_first_chunk().is_some_and(|(id, digest)| {
            *id == hash.id().to_be_bytes() && digest.len() == hash.size()
        })
    })?;
    let format = match attributes {
        SIGNING => reader.0.is_empty().then_some(Format::Key)?,
        SEALED => read_seal_format(reader, hash)?,
        _ => return None,
    };
    Some(Sealed {
        profile: Profile { hash, aes },
        object,
        name: name(hash, public),
        pinned,
        format,
    })
}

/// The format of a seal, which is all that `reader` has left.
fn read_seal_format(mut reader: Reader<'_>, hash: Hash) -> Option<Format<'_>> {
    let format = reader.u8()?;
    let clear = revocation::Bit {
        handle: reader.u32()?,
        number: reader.u8()?,
    };
    match (format, reader.0) {
        (RELEASE_FORMAT, []) => Some(Format::Release(clear)),
        (EITHER_FORMAT, branches) => Some(Format::Either(clear, either_branches(branches, hash)?)),
        _ => None,
    }
}

/// The two `hash` digests that end a [`Format::Either`] blob, and nothing
/// after them.
fn either_branches(branches: &[u8], hash: Hash) -> Option<[&[u8]; 2]> {
    let (held, raised) = branches.split_at_checked(hash.size())?;
    (raised.len() == hash.size()).then_some([held, raised])
}

/// The name of an object: its name algorithm and the digest of its public
/// area.
fn name(hash: Hash, public: &[u8]) -> Vec<u8> {
    [&hash.id().to_be_bytes()[..], &hash.digest(public)].concat()
}

fn hmac(hash: Hash, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    match hash {
        Hash::Sha256 => adkos_crypto::hmac_sha256(key, parts).to_vec(),
        Hash::Sha384 => adkos_crypto::hmac_sha384(key, parts).to_vec(),
    }
}

/// `KDFa` with the HMAC of `hash` (TPM 2.0 part 1, 11.4.10.2), `len` bytes
/// long. It fills memory taken once, so that growing leaves no copy behind.
fn kdfa(
    hash: Hash,
    key: &[u8],
    label: &[u8],
    context_u: &[u8],
    context_v: &[u8],
    len: usize,
) -> Secret<Vec<u8>> {
    let bits = len
        .checked_mul(8)
        .and_then(|bits| u32::try_from(bits).ok())
        .unwrap_or(u32::MAX)
        .to_be_bytes();
    let mut output = Secret::new(alloc::vec![0; len]);
    for (counter, part) in (1u32..).zip(output.expose_mut().chunks_mut(hash.size())) {
        let counter = counter.to_be_bytes();
        let context: [&[u8]; 6] = [&counter, label, &[0], context_u, context_v, &bits];
        let block = Secret::new(hmac(hash, key, &context));
        for (byte, derived) in part.iter_mut().zip(block.expose()) {
            *byte = *derived;
        }
    }
    output
}

/// Checks that the index is our boot counter, defined as [`define_counter`]
/// defines it, rather than an index someone else defined in its place.
pub fn counter_is_genuine(response: &[u8]) -> Result<bool, u32> {
    index_is(response, &counter_public())
}

/// Whether the boot counter was never moved on since it was defined, so it
/// holds no value, by an answer to [`read_counter_public`].
pub fn counter_is_new(response: &[u8]) -> Result<bool, u32> {
    let public = body(response)?.sized().ok_or(MALFORMED)?;
    let attributes = public.get(6..).and_then(<[u8]>::first_chunk);
    Ok(be::u32(*attributes.ok_or(MALFORMED)?) & WRITTEN == 0)
}

/// `TPM2_NV_ReadPublic` of the [`RELEASE`] index, which needs no auth value.
#[must_use]
pub fn read_release_public() -> Vec<u8> {
    Command::new(false, NV_READ_PUBLIC).u32(RELEASE).finish()
}

/// Checks, from an answer to [`read_release_public`], that the [`RELEASE`]
/// index is written only with `writer`, the name of a Secure Boot key.
pub fn release_written_by(response: &[u8], writer: &[u8]) -> Result<bool, u32> {
    index_is(response, &release_public(writer))
}

/// Checks that the public area in an answer to `TPM2_NV_ReadPublic` is
/// `expected`, whether or not the index was written since.
fn index_is(response: &[u8], expected: &[u8]) -> Result<bool, u32> {
    let mut public = Vec::from(body(response)?.sized().ok_or(MALFORMED)?);
    let Some(attributes) = public.get_mut(6..).and_then(<[u8]>::first_chunk_mut) else {
        return Ok(false);
    };
    *attributes = (be::u32(*attributes) & !WRITTEN).to_be_bytes();
    Ok(public == expected)
}

/// The boot counter's value, once the response HMAC of `session` proves it
/// came from the TPM.
pub fn counter_value(response: &[u8], session: &Session, nonce: &[u8]) -> Result<u64, u32> {
    nv_bytes(response, session, nonce).map(be::u64)
}

/// The `N` bytes an `NV_Read` answered, once the response HMAC of `session`
/// proves they came from the TPM.
fn nv_bytes<const N: usize>(
    response: &[u8],
    session: &Session,
    nonce: &[u8],
) -> Result<[u8; N], u32> {
    let (parameters, _, _) = authenticated(response, NV_READ, session, nonce)?;
    let mut reader = Reader(parameters);
    reader
        .sized()
        .and_then(|bytes| bytes.try_into().ok())
        .filter(|_| reader.0.is_empty())
        .ok_or(MALFORMED)
}

/// Checks the answer to [`policy_secret`] by its HMAC.
pub fn secret_proved(response: &[u8], session: &Session, nonce: &[u8]) -> Result<(), u32> {
    authenticated(response, POLICY_SECRET, session, nonce).map(drop)
}

/// The key list version and the floor in the [`RELEASE`] index, once the
/// response HMAC of `session` proves they came from the TPM.
pub fn release_values(response: &[u8], session: &Session, nonce: &[u8]) -> Result<(u64, u64), u32> {
    nv_bytes::<16>(response, session, nonce).and_then(split_release)
}

/// `TPM2_NV_Read` of the [`RELEASE`] index with the owner's empty password
/// and no session, as the loader reads it. A device on the bus can change
/// the answer, so it only names the values that [`policy_release`] then
/// checks inside the TPM.
#[must_use]
pub fn read_release_plainly() -> Vec<u8> {
    Command::new(true, NV_READ)
        .u32(OWNER)
        .u32(RELEASE)
        .authorized(PASSWORD)
        .u16(RELEASE_SIZE)
        .u16(0)
        .finish()
}

/// The key list version and the floor in an answer to
/// [`read_release_plainly`].
pub fn plain_release(response: &[u8]) -> Result<(u64, u64), u32> {
    let values = plain_nv(response)?.try_into().map_err(|_| MALFORMED)?;
    split_release(values)
}

/// The data of an answer to a `TPM2_NV_Read` authorized by a password,
/// whose parameters hold nothing else.
fn plain_nv(response: &[u8]) -> Result<&[u8], u32> {
    let mut reader = body(response)?;
    let size = reader.u32().ok_or(MALFORMED)?;
    let parameters = usize::try_from(size)
        .ok()
        .and_then(|size| reader.take(size))
        .ok_or(MALFORMED)?;
    let mut fields = Reader(parameters);
    fields
        .sized()
        .filter(|_| fields.0.is_empty())
        .ok_or(MALFORMED)
}

fn split_release(values: [u8; 16]) -> Result<(u64, u64), u32> {
    let ([version, floor], []) = values.as_chunks::<8>() else {
        return Err(MALFORMED);
    };
    Ok((be::u64(*version), be::u64(*floor)))
}

pub mod certificate;
pub mod endorsement;
pub mod genuine;
pub mod manufacturers;
pub mod probe;
#[cfg(kani)]
mod proofs;
pub mod revocation;
#[cfg(test)]
mod tests;
