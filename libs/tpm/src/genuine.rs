//! Whether an endorsement key (EK) is a real TPM's: its certificate, read
//! by [`crate::certificate`], must name the EK the TPM answered and chain to
//! a manufacturer's CA (TCG EK Credential Profile 2.5, section 2.2). A device
//! on the TPM's bus can make an EK of its own, but not a certificate for it.
//!
//! The chain is checked by `rustls-webpki`. Its signatures are checked by
//! [`adkos_crypto::verify`]: ECDSA on P-256 and RSA with PKCS #1 v1.5, over
//! SHA-256 or SHA-384. A CA whose key is on another curve, such as P-384,
//! has no audited code to check it yet, so its certificates are refused.
//!
//! There is no trusted clock at boot, and EK certificates outlive the
//! machines they are in, so a chain is checked as it stood when the EK
//! certificate was issued: each CA must have been valid on that day. A
//! certificate dated before 1970 is checked as of 1 January 1970.
//!
//! Attack: `fuzz ek_chain`

use alloc::vec::Vec;
use core::time::Duration;

use adkos_crypto::verify::{SignedHash, ecdsa_p256, rsa_pkcs1};
use rustls_pki_types::alg_id::{
    ECDSA_P256, ECDSA_SHA256, ECDSA_SHA384, RSA_ENCRYPTION, RSA_PKCS1_SHA256, RSA_PKCS1_SHA384,
};
use rustls_pki_types::{
    AlgorithmIdentifier, CertificateDer, InvalidSignature, SignatureVerificationAlgorithm,
    TrustAnchor, UnixTime,
};
use untrusted::{Input, Reader};
use webpki::{EndEntityCert, Error, KeyUsage, anchor_from_trusted_cert};

/// `tcg-kp-EKCertificate` (2.23.133.8.1): an EK certificate that lists its
/// uses must list this one.
const EK_CERTIFICATE: &[u8] = &[0x67, 0x81, 0x05, 0x08, 0x01];

/// The DER `SubjectPublicKeyInfo` of a P-256 key up to its point: the
/// algorithm `id-ecPublicKey` on `prime256v1`, and an uncompressed point.
const P256_KEY_INFO: [u8; 27] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00, 0x04,
];

/// The most CAs between an EK certificate and its root; real chains have
/// one or two.
pub const MAX_INTERMEDIATES: usize = 4;

/// Why an EK certificate does not prove a real TPM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// It is not a certificate that can be read.
    Malformed,
    /// It certifies another key than the EK the TPM answered.
    OtherKey,
    /// Its uses do not include an EK's.
    NotForAnEk,
    /// A certificate of the chain is signed with an algorithm not checked.
    Unsupported,
    /// The chain does not reach a manufacturer's CA, or a signature on it
    /// is wrong.
    Untrusted,
}

/// Whether `certificate` certifies the P-256 EK `point` (`x || y`) through
/// `intermediates`, at most [`MAX_INTERMEDIATES`], up to one of `roots`, the
/// manufacturers' CAs, all in DER. A root that cannot be read is left out.
pub fn check(
    certificate: &[u8],
    point: &[u8; 64],
    roots: &[&[u8]],
    intermediates: &[&[u8]],
) -> Result<(), Refusal> {
    if intermediates.len() > MAX_INTERMEDIATES {
        return Err(Refusal::Untrusted);
    }
    let roots: Vec<CertificateDer<'_>> = roots.iter().map(|&root| root.into()).collect();
    let anchors: Vec<TrustAnchor<'_>> = roots
        .iter()
        .filter_map(|root| anchor_from_trusted_cert(root).ok())
        .collect();
    let intermediates: Vec<CertificateDer<'_>> =
        intermediates.iter().map(|&der| der.into()).collect();
    let certificate = CertificateDer::from(certificate);
    let leaf = EndEntityCert::try_from(&certificate).map_err(|_| Refusal::Malformed)?;
    let key = leaf.subject_public_key_info();
    if key.as_ref().strip_prefix(&P256_KEY_INFO[..]) != Some(&point[..]) {
        return Err(Refusal::OtherKey);
    }
    let issued = match verified(&leaf, &[], &[], UnixTime::since_unix_epoch(Duration::ZERO)) {
        Err(Error::CertNotValidYet { not_before, .. }) => not_before,
        _ => UnixTime::since_unix_epoch(Duration::ZERO),
    };
    verified(&leaf, &anchors, &intermediates, issued).map_err(|error| refusal(&error))
}

/// Whether `leaf` chains to `anchors` as things stood at `time`. Alone, with
/// no CA, the only date `rustls-webpki` can find wrong is the leaf's own.
fn verified(
    leaf: &EndEntityCert<'_>,
    anchors: &[TrustAnchor<'_>],
    intermediates: &[CertificateDer<'_>],
    time: UnixTime,
) -> Result<(), Error> {
    leaf.verify_for_usage(
        ALGORITHMS,
        anchors,
        intermediates,
        time,
        KeyUsage::required_if_present(EK_CERTIFICATE),
        None,
        None,
    )
    .map(|_| ())
}

fn refusal(error: &Error) -> Refusal {
    match error {
        Error::RequiredEkuNotFoundContext(_) => Refusal::NotForAnEk,
        Error::UnsupportedSignatureAlgorithmContext(_)
        | Error::UnsupportedSignatureAlgorithmForPublicKeyContext(_) => Refusal::Unsupported,
        _ => Refusal::Untrusted,
    }
}

/// The signatures a chain may use.
const ALGORITHMS: &[&dyn SignatureVerificationAlgorithm] = &[
    &Ecdsa(SignedHash::Sha256),
    &Ecdsa(SignedHash::Sha384),
    &Rsa(SignedHash::Sha256),
    &Rsa(SignedHash::Sha384),
];

/// ECDSA by a P-256 key.
#[derive(Debug)]
struct Ecdsa(SignedHash);

/// RSA with PKCS #1 v1.5 padding.
#[derive(Debug)]
struct Rsa(SignedHash);

impl SignatureVerificationAlgorithm for Ecdsa {
    /// `public_key` is an uncompressed point, `signature` the DER
    /// `ECDSA-Sig-Value` of `r` and `s`.
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        let point = public_key
            .strip_prefix(&[0x04])
            .and_then(|point| point.try_into().ok())
            .ok_or(InvalidSignature)?;
        let [r, s] = scalars(signature)?;
        ecdsa_p256(self.0, point, message, (&r, &s))
            .then_some(())
            .ok_or(InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        ECDSA_P256
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        match self.0 {
            SignedHash::Sha256 => ECDSA_SHA256,
            SignedHash::Sha384 => ECDSA_SHA384,
        }
    }
}

impl SignatureVerificationAlgorithm for Rsa {
    /// `public_key` is the DER `RSAPublicKey` of the modulus and exponent.
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        let [modulus, exponent] = sequence(public_key)?;
        rsa_pkcs1(self.0, (modulus, exponent), message, signature)
            .then_some(())
            .ok_or(InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        RSA_ENCRYPTION
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        match self.0 {
            SignedHash::Sha256 => RSA_PKCS1_SHA256,
            SignedHash::Sha384 => RSA_PKCS1_SHA384,
        }
    }
}

/// The two positive integers of a DER `SEQUENCE`, each as a P-256 scalar:
/// at most 32 bytes, right-aligned.
fn scalars(der: &[u8]) -> Result<[[u8; 32]; 2], InvalidSignature> {
    let [first, second] = sequence(der)?;
    let aligned = |value: &[u8]| {
        let mut out = [0; 32];
        let start = 32_usize.checked_sub(value.len()).ok_or(InvalidSignature)?;
        out.get_mut(start..)
            .ok_or(InvalidSignature)?
            .copy_from_slice(value);
        Ok(out)
    };
    Ok([aligned(first)?, aligned(second)?])
}

/// The two positive integers of a DER `SEQUENCE` and nothing else, without
/// the zero byte that keeps a high bit positive.
fn sequence(der: &[u8]) -> Result<[&[u8]; 2], InvalidSignature> {
    Input::from(der).read_all(InvalidSignature, |outer| {
        let inner = tagged(outer, SEQUENCE)?;
        inner.read_all(InvalidSignature, |values| {
            Ok([positive(values)?, positive(values)?])
        })
    })
}

const SEQUENCE: u8 = 0x30;
const INTEGER: u8 = 0x02;

/// A positive DER `INTEGER` in its shortest form, without its sign byte.
fn positive<'a>(reader: &mut Reader<'a>) -> Result<&'a [u8], InvalidSignature> {
    let value = tagged(reader, INTEGER)?.as_slice_less_safe();
    match value {
        [] => Err(InvalidSignature),
        [0, rest @ ..] if rest.first().is_some_and(|&byte| byte >= 0x80) => Ok(rest),
        [first, ..] if *first == 0 || *first >= 0x80 => Err(InvalidSignature),
        _ => Ok(value),
    }
}

/// The contents of the DER element with `tag` at `reader`, whose length is
/// in its shortest form and at most two bytes long.
fn tagged<'a>(reader: &mut Reader<'a>, tag: u8) -> Result<Input<'a>, InvalidSignature> {
    let fail = |_| InvalidSignature;
    if reader.read_byte().map_err(fail)? != tag {
        return Err(InvalidSignature);
    }
    let first = reader.read_byte().map_err(fail)?;
    let len = match first {
        0..=0x7f => usize::from(first),
        0x81 => match reader.read_byte().map_err(fail)? {
            short @ 0x80.. => usize::from(short),
            _ => return Err(InvalidSignature),
        },
        0x82 => {
            let high = reader.read_byte().map_err(fail)?;
            let low = reader.read_byte().map_err(fail)?;
            let len = usize::from(u16::from_be_bytes([high, low]));
            if len < 0x100 {
                return Err(InvalidSignature);
            }
            len
        }
        _ => return Err(InvalidSignature),
    };
    reader.read_bytes(len).map_err(fail)
}

#[cfg(test)]
mod tests;
