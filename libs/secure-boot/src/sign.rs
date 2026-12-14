//! A self-signed certificate for a machine's Secure Boot key, and the
//! Authenticode signature (PKCS #7 `SignedData` over an
//! `SpcIndirectDataContent`) that the firmware checks against it.
//!
//! The private key stays in the TPM, so building either takes two steps:
//! take the SHA-256 digest to sign from here, have the TPM sign it with
//! RSASSA-PKCS1-v1_5, then pass the signature back here.
//!
//! Attack: pending LF-11, mutants over the crate, every survivor killed

use alloc::vec::Vec;

use adkos_crypto::sha256;

use crate::der::{
    bits, bmp, boolean, constructed, context, context_primitive, flags, generalized_time, null,
    object, octets, sequence, set_of, set_of_under, small, unsigned, utc_time, utf8,
};

/// The bytes of an RSA-2048 modulus or signature.
pub const RSA_SIZE: usize = 256;

pub(crate) const SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
pub(crate) const RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const SHA256_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
const SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
const CONTENT_TYPE: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03];
const MESSAGE_DIGEST: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04];
const INDIRECT_DATA: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x04];
const PE_IMAGE_DATA: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x0f];
const COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
const SUBJECT_KEY_IDENTIFIER: &[u8] = &[0x55, 0x1d, 0x0e];
const KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
const BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];

/// The certificate's subject and issuer.
const NAME: &str = "adkos Secure Boot";
/// UEFI does not check validity, so the certificate never expires
/// (RFC 5280, 4.1.2.5).
const NOT_BEFORE: &str = "000101000000Z";
const NOT_AFTER: &str = "99991231235959Z";
/// The default exponent the TPM gives an RSA key.
const EXPONENT: &[u8] = &[0x01, 0x00, 0x01];
/// `digitalSignature` (bit 0) and `keyCertSign` (bit 5): the bits up to
/// bit 5, so the last 2 of the byte are unused.
const KEY_USAGE_BITS: u8 = 0x84;
const KEY_USAGE_UNUSED: u8 = 2;

/// `WIN_CERTIFICATE`: its header size, revision 2.0 and type PKCS #7.
const WIN_CERTIFICATE_SIZE: usize = 8;
const REVISION: u16 = 0x0200;
const PKCS_SIGNED_DATA: u16 = 0x0002;
/// The certificate table and each entry in it start on 8 bytes.
const ALIGNMENT: usize = 8;

/// A machine's Secure Boot key, known by its RSA-2048 modulus.
#[derive(Debug)]
pub struct SecureBootKey {
    modulus: [u8; RSA_SIZE],
}

impl SecureBootKey {
    #[must_use]
    pub const fn new(modulus: [u8; RSA_SIZE]) -> Self {
        Self { modulus }
    }

    /// The key whose certificate, as [`Self::certificate`] makes it, is
    /// exactly `certificate`: the modulus is read out of it and the
    /// certificate made again around it, whatever signature it carries,
    /// which is not checked.
    #[must_use]
    pub fn from_certificate(certificate: &[u8]) -> Option<Self> {
        let key = Self::new(crate::der::rsa_modulus(certificate)?);
        key.certificate_signature(certificate)?;
        Some(key)
    }

    /// The key's RSA-2048 modulus, big-endian.
    #[must_use]
    pub const fn modulus(&self) -> &[u8; RSA_SIZE] {
        &self.modulus
    }

    /// The SHA-256 digest the key signs for its self-signed certificate.
    #[must_use]
    pub fn certificate_digest(&self) -> [u8; 32] {
        sha256(&self.certificate_to_sign())
    }

    /// The key's certificate in DER, given the key's `signature` over
    /// [`Self::certificate_digest`]. It goes into `db` or `PK`, and into
    /// each image signature.
    #[must_use]
    pub fn certificate(&self, signature: &[u8; RSA_SIZE]) -> Vec<u8> {
        sequence(&[
            &self.certificate_to_sign(),
            &algorithm(SHA256_WITH_RSA),
            &bits(signature),
        ])
    }

    /// The signature in `certificate` when it is exactly this key's
    /// certificate, as [`Self::certificate`] makes it; it does not check
    /// the signature itself.
    #[must_use]
    pub fn certificate_signature(&self, certificate: &[u8]) -> Option<[u8; RSA_SIZE]> {
        let start = certificate.len().checked_sub(RSA_SIZE)?;
        let signature: [u8; RSA_SIZE] = certificate.get(start..)?.try_into().ok()?;
        (self.certificate(&signature) == certificate).then_some(signature)
    }

    /// `image` with an Authenticode signature appended in a new certificate
    /// table, given the key's `certificate_signature` (see
    /// [`Self::certificate`]) and its `image_signature` over
    /// [`image_digest`] of the same `image`. `None` exactly when
    /// [`image_digest`] is.
    #[must_use]
    pub fn signed_image(
        &self,
        image: &[u8],
        certificate_signature: &[u8; RSA_SIZE],
        image_signature: &[u8; RSA_SIZE],
    ) -> Option<Vec<u8>> {
        let (entry, hash) = signable(image)?;
        let signature = self.signed_data(&hash, certificate_signature, image_signature);
        let table = win_certificate(&signature)?;
        let directory = [
            u32::try_from(image.len()).ok()?.to_le_bytes(),
            u32::try_from(table.len()).ok()?.to_le_bytes(),
        ]
        .concat();
        let mut signed = [image, &table].concat();
        signed
            .get_mut(entry..entry.checked_add(directory.len())?)?
            .copy_from_slice(&directory);
        Some(signed)
    }

    /// The `TBSCertificate` of the key's self-signed certificate: a CA
    /// named `CN=adkos Secure Boot` that never expires.
    fn certificate_to_sign(&self) -> Vec<u8> {
        let name = name();
        let validity = sequence(&[&utc_time(NOT_BEFORE), &generalized_time(NOT_AFTER)]);
        let rsa_public_key = sequence(&[&unsigned(&self.modulus), &unsigned(EXPONENT)]);
        let public_key = sequence(&[&algorithm(RSA_ENCRYPTION), &bits(&rsa_public_key)]);
        sequence(&[
            &constructed(context(0), &[&small(2)]),
            &self.serial(),
            &algorithm(SHA256_WITH_RSA),
            &name,
            &validity,
            &name,
            &public_key,
            &constructed(context(3), &[&extensions(&rsa_public_key)]),
        ])
    }

    /// The `ContentInfo` holding the `SignedData` for an image whose
    /// Authenticode hash is `hash`.
    fn signed_data(
        &self,
        hash: &[u8; 32],
        certificate_signature: &[u8; RSA_SIZE],
        image_signature: &[u8; RSA_SIZE],
    ) -> Vec<u8> {
        let digest_algorithm = algorithm(SHA256);
        let content = sequence(&[
            &object(INDIRECT_DATA),
            &constructed(context(0), &[&indirect_data(hash)]),
        ]);
        let [content_type, message_digest] = attributes(hash);
        let signer = sequence(&[
            &small(1),
            &self.issuer_and_serial(),
            &digest_algorithm,
            &set_of_under(context(0), &[&content_type, &message_digest]),
            &algorithm(RSA_ENCRYPTION),
            &octets(image_signature),
        ]);
        let signed_data = sequence(&[
            &small(1),
            &set_of(&[&digest_algorithm]),
            &content,
            &self.certificates(certificate_signature),
            &set_of(&[&signer]),
        ]);
        sequence(&[
            &object(SIGNED_DATA),
            &constructed(context(0), &[&signed_data]),
        ])
    }

    /// The signer's `IssuerAndSerialNumber`, naming the key's certificate.
    pub(crate) fn issuer_and_serial(&self) -> Vec<u8> {
        sequence(&[&name(), &self.serial()])
    }

    /// The `certificates` field of a `SignedData`: the key's certificate.
    pub(crate) fn certificates(&self, certificate_signature: &[u8; RSA_SIZE]) -> Vec<u8> {
        constructed(context(0), &[&self.certificate(certificate_signature)])
    }

    /// A positive serial number from the key, so each machine's certificate
    /// has its own.
    fn serial(&self) -> Vec<u8> {
        let mut serial: [u8; 16] = leading(&sha256(&self.modulus));
        serial[0] &= 0x7f;
        unsigned(&serial)
    }
}

/// The SHA-256 digest the key signs for an Authenticode signature over
/// `image`, or `None` when `image` is not a PE32+ image this crate can hash,
/// already has a certificate table or does not end on 8 bytes, since
/// padding it would change its hash.
#[must_use]
pub fn image_digest(image: &[u8]) -> Option<[u8; 32]> {
    let (_, hash) = signable(image)?;
    let [content_type, message_digest] = attributes(&hash);
    Some(sha256(&set_of(&[&content_type, &message_digest])))
}

/// Where the certificate table entry of `image` lies and its Authenticode
/// hash, when [`image_digest`] accepts it.
fn signable(image: &[u8]) -> Option<(usize, [u8; 32])> {
    let entry = crate::unsigned_certificate_entry(image)?;
    if !image.len().is_multiple_of(ALIGNMENT) {
        return None;
    }
    Some((entry, crate::authenticode_sha256(image)?))
}

/// The certificate table holding one `WIN_CERTIFICATE` with `signature`,
/// padded with zeros to 8 bytes; its length counts the padding.
fn win_certificate(signature: &[u8]) -> Option<Vec<u8>> {
    let size = WIN_CERTIFICATE_SIZE
        .checked_add(signature.len())?
        .checked_next_multiple_of(ALIGNMENT)?;
    let mut table = Vec::with_capacity(size);
    table.extend_from_slice(&u32::try_from(size).ok()?.to_le_bytes());
    table.extend_from_slice(&REVISION.to_le_bytes());
    table.extend_from_slice(&PKCS_SIGNED_DATA.to_le_bytes());
    table.extend_from_slice(signature);
    table.resize(size, 0);
    Some(table)
}

/// The signed attributes for an image whose Authenticode hash is `hash`:
/// the content type, and the digest of the `SpcIndirectDataContent`
/// without its tag and length.
pub(crate) fn attributes(hash: &[u8; 32]) -> [Vec<u8>; 2] {
    let content_type = sequence(&[&object(CONTENT_TYPE), &set_of(&[&object(INDIRECT_DATA)])]);
    let digest = sha256(&indirect_data_content(hash));
    let message_digest = sequence(&[&object(MESSAGE_DIGEST), &set_of(&[&octets(&digest)])]);
    [content_type, message_digest]
}

/// The `SpcIndirectDataContent` naming a PE image and its hash.
fn indirect_data(hash: &[u8; 32]) -> Vec<u8> {
    sequence(&[&indirect_data_content(hash)])
}

/// The parts of the `SpcIndirectDataContent`: the fixed `SpcPeImageData`
/// every signing tool writes, and the image's hash. EDK2 expects the hash
/// to end them.
fn indirect_data_content(hash: &[u8; 32]) -> Vec<u8> {
    let link = constructed(context(2), &[&bmp(context_primitive(0), "<<<Obsolete>>>")]);
    let image_data = sequence(&[&bits(&[]), &constructed(context(0), &[&link])]);
    [
        sequence(&[&object(PE_IMAGE_DATA), &image_data]),
        sequence(&[&algorithm(SHA256), &octets(hash)]),
    ]
    .concat()
}

/// The extensions of a CA certificate for `rsa_public_key` (RFC 5280,
/// 4.2): basic constraints and key usage, both critical, and the subject
/// key identifier, the first 160 bits of the key's SHA-256 digest
/// (RFC 7093, 2).
fn extensions(rsa_public_key: &[u8]) -> Vec<u8> {
    let ca = sequence(&[&boolean(true)]);
    let usage = flags(KEY_USAGE_UNUSED, &[KEY_USAGE_BITS]);
    let identifier: [u8; 20] = leading(&sha256(rsa_public_key));
    sequence(&[
        &extension(BASIC_CONSTRAINTS, true, &ca),
        &extension(KEY_USAGE, true, &usage),
        &extension(SUBJECT_KEY_IDENTIFIER, false, &octets(&identifier)),
    ])
}

fn extension(identifier: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let critical = if critical { boolean(true) } else { Vec::new() };
    sequence(&[&object(identifier), &critical, &octets(value)])
}

/// An `AlgorithmIdentifier` with `NULL` parameters.
pub(crate) fn algorithm(identifier: &[u8]) -> Vec<u8> {
    sequence(&[&object(identifier), &null()])
}

/// The name `CN=adkos Secure Boot`.
fn name() -> Vec<u8> {
    let common_name = sequence(&[&object(COMMON_NAME), &utf8(NAME)]);
    sequence(&[&set_of(&[&common_name])])
}

/// The first `N` bytes of a SHA-256 digest.
fn leading<const N: usize>(digest: &[u8; 32]) -> [u8; N] {
    digest.first_chunk().copied().unwrap_or([0; N])
}
