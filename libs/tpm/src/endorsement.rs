//! The proof that a storage primary lives in the same TPM as the endorsement
//! key (EK): a credential made for the EK and bound to the primary's name
//! (`TPM2_MakeCredential`, TPM 2.0 part 1, section 24) is given back only by
//! a TPM that holds both, through `TPM2_ActivateCredential`.
//!
//! The proof says nothing about the TPM until the EK is known to be a real
//! TPM's, by its certificate from the manufacturer: a device answering for
//! the TPM can make an EK of its own. That check is not made yet; it belongs
//! where [`endorsement_primary`] answers the EK.
//!
//! Crypto: ours: AES-256 and AES-128-CFB; wraps adkos-crypto
//!
//! Attack: pending COB-6, mutants over the crate, every survivor killed

use alloc::vec::Vec;

use super::{
    Command, ECC, Hash, MALFORMED, NOBODY, NULL, PASSWORD, POLICY, POLICY_SECRET, Primary, Profile,
    Reader, SESSIONS, SHA256, START_AUTH_SESSION, body, create_primary, created_primary, hmac,
    kdfa, kdfe, parameters,
};

/// The endorsement hierarchy, whose primary is the EK.
const ENDORSEMENT: u32 = 0x4000_000b;
const ACTIVATE_CREDENTIAL: u32 = 0x147;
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
/// The hash of the EK's name, of its `KDFe` and of the credential's HMAC.
const EK_HASH: Hash = Hash::Sha256;
/// The bytes of the AES-128 key that wraps the credential.
const KEY_BYTES: usize = 16;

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

/// The credential blob and the encrypted secret that give `credential` only
/// to the TPM that holds the EK at `ek_point` and an object named
/// `object_name` (TPM 2.0 part 1, section 24): a seed from `KDFe` with the
/// label `IDENTITY` over the secret `ephemeral` shares with the EK, the
/// credential encrypted with AES-128 in CFB mode under a key derived from
/// the seed and the name, and an HMAC over both. `None` when `ephemeral`
/// is out of range or the point is not on the curve.
#[must_use]
pub fn make_credential(
    ek_point: &[u8; 64],
    ephemeral: &[u8; 32],
    object_name: &[u8],
    credential: &[u8],
) -> Option<(Vec<u8>, Vec<u8>)> {
    let (share, seed) = kdfe(EK_HASH, b"IDENTITY\0", ephemeral, ek_point)?;
    let key = kdfa(
        EK_HASH,
        seed.expose(),
        b"STORAGE",
        object_name,
        &[],
        KEY_BYTES,
    );
    let identity = Command(Vec::new()).sized(credential).0;
    let encrypted = cfb_encrypt(key.expose().first_chunk()?, identity);
    let hmac_key = kdfa(
        EK_HASH,
        seed.expose(),
        b"INTEGRITY",
        &[],
        &[],
        EK_HASH.size(),
    );
    let outer = hmac(EK_HASH, hmac_key.expose(), &[&encrypted, object_name]);
    let id_object = Command(Vec::new()).sized(&outer).bytes(&encrypted).0;
    let secret = Command(Vec::new())
        .sized(&share[..32])
        .sized(&share[32..])
        .0;
    Some((id_object, secret))
}

/// AES-128 in CFB mode with a zero IV, as the TPM wraps a credential.
fn cfb_encrypt(key: &[u8; KEY_BYTES], mut data: Vec<u8>) -> Vec<u8> {
    let cipher = adkos_crypto::Aes128::new(key);
    let mut register = [0; 16];
    for block in data.chunks_mut(16) {
        let stream = cipher.encrypt(&register);
        for ((byte, mask), next) in block.iter_mut().zip(stream).zip(register.iter_mut()) {
            *byte ^= mask;
            *next = *byte;
        }
    }
    data
}

/// `TPM2_ActivateCredential` of the object at `object`, authorized with its
/// empty auth value, with the EK at `ek`, authorized through the policy
/// `session` with the caller's `nonce`; `credential` is the blob and secret
/// of [`make_credential`]. The session stays open, for the caller to flush.
#[must_use]
pub fn activate_credential(
    object: u32,
    (ek, session): (u32, u32),
    nonce: &[u8],
    (id_object, secret): (&[u8], &[u8]),
) -> Vec<u8> {
    let auth = Command(Vec::new())
        .u32(PASSWORD)
        .u16(0)
        .u8(0)
        .u16(0)
        .u32(session)
        .sized(nonce)
        .u8(CONTINUE)
        .u16(0)
        .0;
    Command::new(true, ACTIVATE_CREDENTIAL)
        .u32(object)
        .u32(ek)
        .u32(u32::try_from(auth.len()).unwrap_or(0))
        .bytes(&auth)
        .sized(id_object)
        .sized(secret)
        .finish()
}

/// Whether the answer to [`activate_credential`] gives back `credential`,
/// compared in constant time; the TPM's refusal is answered as its code.
pub fn activated(response: &[u8], credential: &[u8]) -> Result<bool, u32> {
    let mut reader = body(response)?;
    if response.first_chunk() != Some(&SESSIONS.to_be_bytes()) {
        return Err(MALFORMED);
    }
    let len = usize::try_from(reader.u32().ok_or(MALFORMED)?).map_err(|_| MALFORMED)?;
    let mut parameters = Reader(reader.take(len).ok_or(MALFORMED)?);
    let given = parameters.sized().ok_or(MALFORMED)?;
    if !parameters.0.is_empty() {
        return Err(MALFORMED);
    }
    Ok(adkos_crypto::same_bytes(given, credential))
}

#[cfg(test)]
mod tests;
