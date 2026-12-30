//! The proof that a storage primary was made in the same TPM as the endorsement
//! key (EK): a restricted HMAC key drawn for this one proof is wrapped to the
//! EK, so only the TPM that holds the EK can import it, and with it that TPM
//! signs a statement that it created the primary (`TPM2_CertifyCreation`), as
//! the TCG's "EK-Based Key Attestation with TPM Firmware Version" describes.
//! The TPM checks a ticket only it can make, so the statement holds also on a
//! TPM with CVE-2026-6726, whose `TPM2_ActivateCredential` and
//! `TPM2_Certify` can vouch for a key that is not in it.
//!
//! The proof says nothing about the TPM until the EK is known to be a real
//! TPM's, by its certificate from the manufacturer ([`crate::genuine`]): a
//! device answering for the TPM can make an EK of its own.
//!
//! Crypto: wraps adkos-crypto
//!
//! Attack: `fuzz tpm_responses`, `mutants libs/tpm/src/endorsement.rs`

use alloc::vec::Vec;

use adkos_crypto::Secret;

use super::{
    Command, ECC, HMAC, Hash, KEYED_HASH, LOAD, MALFORMED, NOBODY, NULL, PASSWORD, POLICY,
    POLICY_SECRET, Primary, Profile, Reader, SESSIONS, SHA256, START_AUTH_SESSION, body,
    create_primary, created_primary, hmac, kdfa, kdfe, name, parameters,
};

/// The endorsement hierarchy, whose primary is the EK.
const ENDORSEMENT: u32 = 0x4000_000b;
const CERTIFY_CREATION: u32 = 0x14a;
const IMPORT: u32 = 0x156;
/// `fixedTPM`, `fixedParent`, `sensitiveDataOrigin`, `adminWithPolicy`,
/// `restricted` and `decrypt`.
const EK_ATTRIBUTES: u32 = 0x0003_00b2;
/// `PolicySecret(TPM_RH_ENDORSEMENT)` from the zero digest: the EK is used
/// by whoever knows the endorsement hierarchy's auth value.
const EK_POLICY: [u8; 32] = [
    0x83, 0x71, 0x97, 0x67, 0x44, 0x84, 0xb3, 0xf8, 0x1a, 0x90, 0xcc, 0x8d, 0x46, 0xa5, 0xd7, 0x24,
    0xfd, 0x52, 0xd7, 0x6e, 0x06, 0x52, 0x0b, 0x64, 0xf2, 0xa1, 0xda, 0x1b, 0x33, 0x14, 0x69, 0xaa,
];
/// The session attribute that keeps a session open after the command.
const CONTINUE: u8 = 0x01;
/// The hash of the EK's name, of its `KDFe` and of all the proof makes.
const EK_HASH: Hash = Hash::Sha256;
/// The bytes of the AES-128 key that wraps what is sent to the EK.
const KEY_BYTES: usize = 16;
/// `userWithAuth`, `noDA`, `restricted` and `sign`: a key made outside the
/// TPM that signs only what the TPM itself states.
const CERTIFIER_ATTRIBUTES: u32 = 0x0005_0440;
/// `TPM_GENERATED_VALUE`, which starts every statement of the TPM's own.
const GENERATED: u32 = 0xff54_4347;
/// `TPM_ST_ATTEST_CREATION`: the statement that the TPM created an object.
const CREATION_STATEMENT: u16 = 0x801a;
/// The bytes of a statement's clock (`TPMS_CLOCK_INFO`) and of the TPM's
/// firmware version.
const CLOCK_AND_FIRMWARE: usize = 17 + 8;

/// The EK template of the TCG EK Credential Profile for ECC NIST P-256 (low
/// range, template L-2) up to its unique field: AES-128 in CFB mode, no
/// scheme, curve P-256 and no KDF.
fn template() -> Vec<u8> {
    let parameters = parameters(Profile {
        hash: EK_HASH,
        aes: 128,
    });
    Command(Vec::new())
        .u16(ECC)
        .u16(SHA256)
        .u32(EK_ATTRIBUTES)
        .sized(&EK_POLICY)
        .bytes(&parameters)
        .0
}

/// Creates the EK under the endorsement hierarchy, with its empty auth
/// value, from the L-2 template and a unique field of two zero coordinates
/// of 32 bytes, the key the manufacturer certifies.
#[must_use]
pub fn endorsement_key() -> Vec<u8> {
    let public = Command(template()).sized(&[0; 32]).sized(&[0; 32]).0;
    create_primary(ENDORSEMENT, &public)
}

/// The EK in the answer to [`endorsement_key`]: its handle, name and point.
pub fn endorsement_primary(response: &[u8]) -> Result<Primary, u32> {
    created_primary(response, &template(), EK_HASH)
}

/// A policy session on SHA-256, neither salted nor bound, for
/// [`policy_endorsement`].
#[must_use]
pub fn endorsement_session(nonce: &[u8]) -> Vec<u8> {
    Command::new(false, START_AUTH_SESSION)
        .u32(NOBODY)
        .u32(NOBODY)
        .sized(nonce)
        .u16(0)
        .u8(POLICY)
        .u16(NULL)
        .u16(SHA256)
        .finish()
}

/// `PolicySecret` with the endorsement hierarchy's empty auth value in the
/// policy session `session`, which the EK's policy requires.
#[must_use]
pub fn policy_endorsement(session: u32) -> Vec<u8> {
    Command::new(true, POLICY_SECRET)
        .u32(ENDORSEMENT)
        .u32(session)
        .authorized(PASSWORD)
        .u16(0)
        .u16(0)
        .u16(0)
        .u32(0)
        .finish()
}

/// The key that certifies one proof, as it is sent to the TPM: its public
/// area, and its sensitive area wrapped to the EK.
#[derive(Debug, PartialEq, Eq)]
pub struct Certifier {
    public: Vec<u8>,
    duplicate: Vec<u8>,
    secret: Vec<u8>,
}

impl Certifier {
    /// The HMAC key `key`, its name blinded with `blind`, wrapped to the EK
    /// at `ek_point` (TPM 2.0 part 1, 23.3 and annex C.6.3): a seed from
    /// `KDFe` with the label `DUPLICATE` over the secret `ephemeral` shares
    /// with the EK, the sensitive area encrypted with AES-128 in CFB mode
    /// under a key derived from the seed and the name, and an HMAC over
    /// both. `None` when `ephemeral` is out of range or the point is not on
    /// the curve.
    #[must_use]
    pub fn new(
        ek_point: &[u8; 64],
        ephemeral: &[u8; 32],
        key: &[u8; 32],
        blind: &[u8; 32],
    ) -> Option<Self> {
        let (share, seed) = kdfe(EK_HASH, b"DUPLICATE\0", ephemeral, ek_point)?;
        let public = certifier_public(key, blind);
        let name = name(EK_HASH, &public);
        let len = 32u16.to_be_bytes();
        let sensitive = Secret::new(
            [
                &KEYED_HASH.to_be_bytes()[..],
                &[0; 2],
                &len,
                blind,
                &len,
                key,
            ]
            .concat(),
        );
        let secret = Command(Vec::new())
            .sized(&share[..32])
            .sized(&share[32..])
            .0;
        Some(Self {
            duplicate: wrap(seed.expose(), &name, sensitive.expose())?,
            public,
            secret,
        })
    }

    /// `TPM2_Import` of the key under the EK at `ek`, authorized through the
    /// policy `session` with the caller's `nonce`. The session stays open.
    #[must_use]
    pub fn import(&self, ek: u32, session: u32, nonce: &[u8]) -> Vec<u8> {
        with_policy(IMPORT, ek, session, nonce)
            .u16(0)
            .sized(&self.public)
            .sized(&self.duplicate)
            .sized(&self.secret)
            .u16(NULL)
            .finish()
    }

    /// `TPM2_Load` of the key under the EK at `ek` from the answer to
    /// [`Self::import`], authorized as that was, once the session has run
    /// [`policy_endorsement`] again.
    pub fn load(
        &self,
        imported: &[u8],
        ek: u32,
        session: u32,
        nonce: &[u8],
    ) -> Result<Vec<u8>, u32> {
        let mut parameters = answered(imported)?;
        let private = parameters.sized().ok_or(MALFORMED)?;
        if !parameters.0.is_empty() {
            return Err(MALFORMED);
        }
        Ok(with_policy(LOAD, ek, session, nonce)
            .sized(private)
            .sized(&self.public)
            .finish())
    }
}

/// The public area of the HMAC key `key`, whose unique field hides it behind
/// `blind`.
fn certifier_public(key: &[u8; 32], blind: &[u8; 32]) -> Vec<u8> {
    let hidden = Secret::new([&blind[..], key].concat());
    Command(Vec::new())
        .u16(KEYED_HASH)
        .u16(SHA256)
        .u32(CERTIFIER_ATTRIBUTES)
        .u16(0)
        .u16(HMAC)
        .u16(SHA256)
        .sized(&EK_HASH.digest(hidden.expose()))
        .0
}

/// `sensitive`, sized, encrypted and authenticated for the object `name`
/// with keys derived from `seed` (TPM 2.0 part 1, 22.4).
fn wrap(seed: &[u8], name: &[u8], sensitive: &[u8]) -> Option<Vec<u8>> {
    let key = kdfa(EK_HASH, seed, b"STORAGE", name, &[], KEY_BYTES);
    let mut encrypted = Command(Vec::new()).sized(sensitive).0;
    adkos_crypto::aes128_cfb_encrypt(key.expose().first_chunk()?, &mut encrypted);
    let hmac_key = kdfa(EK_HASH, seed, b"INTEGRITY", &[], &[], EK_HASH.size());
    let outer = hmac(EK_HASH, hmac_key.expose(), &[&encrypted, name]);
    Some(Command(Vec::new()).sized(&outer).bytes(&encrypted).0)
}

/// The start of command `code` on the EK at `ek`, authorized through the
/// policy `session`, which stays open, with the caller's `nonce`.
fn with_policy(code: u32, ek: u32, session: u32, nonce: &[u8]) -> Command {
    let auth = Command(Vec::new())
        .u32(session)
        .sized(nonce)
        .u8(CONTINUE)
        .u16(0)
        .0;
    Command::new(true, code)
        .u32(ek)
        .u32(u32::try_from(auth.len()).unwrap_or(0))
        .bytes(&auth)
}

/// What the TPM says of an object it created, from the answer that gave the
/// object: the hash of its creation data, and the ticket only that TPM makes.
#[derive(Debug, PartialEq, Eq)]
pub struct Creation<'a> {
    hash: &'a [u8],
    ticket_kind: &'a [u8],
    ticket: &'a [u8],
}

impl<'a> Creation<'a> {
    /// The creation in the answer to `TPM2_CreatePrimary`.
    pub fn read(response: &'a [u8]) -> Result<Self, u32> {
        let mut reader = body(response)?;
        reader.u32().ok_or(MALFORMED)?;
        reader.u32().ok_or(MALFORMED)?;
        reader.sized().ok_or(MALFORMED)?;
        reader.sized().ok_or(MALFORMED)?;
        Ok(Self {
            hash: reader.sized().ok_or(MALFORMED)?,
            ticket_kind: reader.take(6).ok_or(MALFORMED)?,
            ticket: reader.sized().ok_or(MALFORMED)?,
        })
    }

    /// `TPM2_CertifyCreation` of the `object` this is the creation of, signed
    /// with the [`Certifier`] loaded at `certifier`.
    #[must_use]
    pub fn certify(&self, certifier: u32, object: u32) -> Vec<u8> {
        Command::new(true, CERTIFY_CREATION)
            .u32(certifier)
            .u32(object)
            .authorized(PASSWORD)
            .u16(0)
            .sized(self.hash)
            .u16(NULL)
            .bytes(self.ticket_kind)
            .sized(self.ticket)
            .finish()
    }
}

/// Whether the answer to [`Creation::certify`] is a statement, signed with
/// the certifier's `key`, that the TPM created the object `object_name`. Any
/// other kind of statement does not count, since a TPM with CVE-2026-6726
/// signs false ones; the TPM's refusal is answered as its code.
pub fn certified(response: &[u8], key: &[u8; 32], object_name: &[u8]) -> Result<bool, u32> {
    let mut parameters = answered(response)?;
    let statement = parameters.sized().ok_or(MALFORMED)?;
    let signature = parameters.0;
    let proof = hmac(EK_HASH, key, &[&EK_HASH.digest(statement)]);
    let expected = Command(Vec::new()).u16(HMAC).u16(SHA256).bytes(&proof).0;
    Ok(adkos_crypto::same_bytes(signature, &expected)
        && created_name(statement).is_some_and(|name| name == object_name))
}

/// The name of the object that `statement` says the TPM created.
fn created_name(statement: &[u8]) -> Option<&[u8]> {
    let mut reader = Reader(statement);
    if reader.u32()? != GENERATED || reader.u16()? != CREATION_STATEMENT {
        return None;
    }
    let _signer = reader.sized()?;
    let _extra = reader.sized()?;
    reader.take(CLOCK_AND_FIRMWARE)?;
    let name = reader.sized()?;
    let _creation_hash = reader.sized()?;
    reader.0.is_empty().then_some(name)
}

/// The parameters of the answer to a command that was authorized.
fn answered(response: &[u8]) -> Result<Reader<'_>, u32> {
    let mut reader = body(response)?;
    if response.first_chunk() != Some(&SESSIONS.to_be_bytes()) {
        return Err(MALFORMED);
    }
    let len = usize::try_from(reader.u32().ok_or(MALFORMED)?).map_err(|_| MALFORMED)?;
    reader.take(len).map(Reader).ok_or(MALFORMED)
}

#[cfg(test)]
mod tests;
