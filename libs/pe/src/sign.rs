//! A self-signed certificate for a machine's Secure Boot key, and the
//! Authenticode signature (PKCS #7 `SignedData` over an
//! `SpcIndirectDataContent`) that the firmware checks against it.
//!
//! The private key stays in the TPM, so building either takes two steps:
//! hash the bytes to sign with SHA-256, have the TPM sign the digest with
//! RSASSA-PKCS1-v1_5, then pass the signature back here.

use alloc::vec::Vec;

use adkos_crypto::sha256;

use crate::der::{
    SET, bits, bmp, boolean, constructed, context, context_primitive, generalized_time, null,
    object, octets, sequence, small, unsigned, utc_time, utf8,
};

/// The bytes of an RSA-2048 modulus or signature.
pub const RSA_SIZE: usize = 256;

const SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const SHA256_WITH_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
const SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
const CONTENT_TYPE: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03];
const MESSAGE_DIGEST: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04];
const INDIRECT_DATA: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x04];
const PE_IMAGE_DATA: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x01, 0x0f];
const COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
const BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];

/// The certificate's subject and issuer.
const NAME: &str = "adkos Secure Boot";
/// UEFI does not check validity, so the certificate never expires
/// (RFC 5280, 4.1.2.5).
const NOT_BEFORE: &str = "000101000000Z";
const NOT_AFTER: &str = "99991231235959Z";
/// The default exponent the TPM gives an RSA key.
const EXPONENT: &[u8] = &[0x01, 0x00, 0x01];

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

    /// The `TBSCertificate` of the key's self-signed certificate, which the
    /// key signs.
    #[must_use]
    pub fn certificate_to_sign(&self) -> Vec<u8> {
        let signature_algorithm = algorithm(SHA256_WITH_RSA);
        let name = name();
        let validity = sequence(&[&utc_time(NOT_BEFORE), &generalized_time(NOT_AFTER)]);
        let public_key = sequence(&[
            &algorithm(RSA_ENCRYPTION),
            &bits(&sequence(&[&unsigned(&self.modulus), &unsigned(EXPONENT)])),
        ]);
        let ca = sequence(&[
            &object(BASIC_CONSTRAINTS),
            &boolean(true),
            &octets(&sequence(&[&boolean(true)])),
        ]);
        sequence(&[
            &constructed(context(0), &[&small(2)]),
            &self.serial(),
            &signature_algorithm,
            &name,
            &validity,
            &name,
            &public_key,
            &constructed(context(3), &[&sequence(&[&ca])]),
        ])
    }

    /// The key's certificate in DER, given the key's `signature` over the
    /// SHA-256 digest of [`Self::certificate_to_sign`].
    #[must_use]
    pub fn certificate(&self, signature: &[u8; RSA_SIZE]) -> Vec<u8> {
        sequence(&[
            &self.certificate_to_sign(),
            &algorithm(SHA256_WITH_RSA),
            &bits(signature),
        ])
    }

    /// `image` with an Authenticode signature appended in a new certificate
    /// table, given the key's `certificate_signature` (see
    /// [`Self::certificate`]) and its `image_signature` over the SHA-256
    /// digest of [`attributes_to_sign`] for the image's Authenticode hash.
    /// `None` when `image` is not a PE32+ image this crate can hash, already
    /// has a certificate table or does not end on 8 bytes, since padding
    /// would change its hash.
    #[must_use]
    pub fn signed_image(
        &self,
        image: &[u8],
        certificate_signature: &[u8; RSA_SIZE],
        image_signature: &[u8; RSA_SIZE],
    ) -> Option<Vec<u8>> {
        let entry = crate::unsigned_certificate_entry(image)?;
        if !image.len().is_multiple_of(ALIGNMENT) {
            return None;
        }
        let hash = crate::authenticode_sha256(image)?;
        let signed_data = self.signed_data(&hash, certificate_signature, image_signature);
        let size = WIN_CERTIFICATE_SIZE
            .checked_add(signed_data.len())?
            .next_multiple_of(ALIGNMENT);
        let table = u32::try_from(image.len()).ok()?;
        let size_field = u32::try_from(size).ok()?;
        let mut signed = Vec::with_capacity(image.len().checked_add(size)?);
        signed.extend_from_slice(image);
        signed
            .get_mut(entry..entry.checked_add(8)?)?
            .copy_from_slice(&[table.to_le_bytes(), size_field.to_le_bytes()].concat());
        signed.extend_from_slice(&size_field.to_le_bytes());
        signed.extend_from_slice(&REVISION.to_le_bytes());
        signed.extend_from_slice(&PKCS_SIGNED_DATA.to_le_bytes());
        signed.extend_from_slice(&signed_data);
        signed.resize(image.len().checked_add(size)?, 0);
        Some(signed)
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
        let mut attributes = attributes_to_sign(hash);
        if let Some(tag) = attributes.first_mut() {
            *tag = context(0);
        }
        let signer = sequence(&[
            &small(1),
            &sequence(&[&name(), &self.serial()]),
            &digest_algorithm,
            &attributes,
            &algorithm(RSA_ENCRYPTION),
            &octets(image_signature),
        ]);
        let signed_data = sequence(&[
            &small(1),
            &constructed(SET, &[&digest_algorithm]),
            &content,
            &constructed(context(0), &[&self.certificate(certificate_signature)]),
            &constructed(SET, &[&signer]),
        ]);
        sequence(&[
            &object(SIGNED_DATA),
            &constructed(context(0), &[&signed_data]),
        ])
    }

    /// A positive serial number from the key, so each machine's certificate
    /// has its own.
    fn serial(&self) -> Vec<u8> {
        let mut serial = [0; 16];
        serial.copy_from_slice(sha256(&self.modulus).get(..16).unwrap_or(&[0; 16]));
        serial[0] &= 0x7f;
        unsigned(&serial)
    }
}

/// The signed attributes of an Authenticode signature over an image whose
/// Authenticode hash is `hash`, as the `SET` whose SHA-256 digest the key
/// signs: the content type and the digest of the `SpcIndirectDataContent`.
#[must_use]
pub fn attributes_to_sign(hash: &[u8; 32]) -> Vec<u8> {
    let content = indirect_data(hash);
    let digest = sha256(content.get(header_len(&content)..).unwrap_or_default());
    let content_type = sequence(&[
        &object(CONTENT_TYPE),
        &constructed(SET, &[&object(INDIRECT_DATA)]),
    ]);
    let message_digest = sequence(&[
        &object(MESSAGE_DIGEST),
        &constructed(SET, &[&octets(&digest)]),
    ]);
    constructed(SET, &[&content_type, &message_digest])
}

/// The `SpcIndirectDataContent` naming a PE image and its hash, with the
/// fixed `SpcPeImageData` every signing tool writes.
fn indirect_data(hash: &[u8; 32]) -> Vec<u8> {
    let link = constructed(context(2), &[&bmp(context_primitive(0), "<<<Obsolete>>>")]);
    let image_data = sequence(&[&bits(&[]), &constructed(context(0), &[&link])]);
    sequence(&[
        &sequence(&[&object(PE_IMAGE_DATA), &image_data]),
        &sequence(&[&algorithm(SHA256), &octets(hash)]),
    ])
}

/// An `AlgorithmIdentifier` with `NULL` parameters.
fn algorithm(identifier: &[u8]) -> Vec<u8> {
    sequence(&[&object(identifier), &null()])
}

/// The name `CN=adkos Secure Boot`.
fn name() -> Vec<u8> {
    let common_name = sequence(&[&object(COMMON_NAME), &utf8(NAME)]);
    sequence(&[&constructed(SET, &[&common_name])])
}

/// The length of the tag and length bytes of the DER element `der`.
fn header_len(der: &[u8]) -> usize {
    match der.get(1) {
        Some(&length) if length & 0x80 != 0 => 2 + usize::from(length & 0x7f),
        _ => 2,
    }
}
