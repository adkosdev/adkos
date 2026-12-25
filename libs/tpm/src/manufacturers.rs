//! The manufacturers' CAs that EK certificates are checked against, built
//! into the image from `libs/tpm/manufacturers/`, whose README says where
//! each comes from. A TPM keeps only its EK certificate, and nothing is
//! fetched at boot, so the CAs between a root and the EK are kept here too.
//!
//! The chain check compares the signed bytes and signatures of the
//! chains a TPM presents with those of these CAs.
//!
//! Attack: `fuzz ek_chain`

use crate::genuine::Cas;
use crate::genuine::der::{as_utf8, certificate};

mod list;

pub use list::{ANCHORS_NAMES, INTERMEDIATES_NAMES};

/// Every manufacturer's CA, for [`crate::genuine::check`].
pub const CAS: Cas<'static> = Cas {
    anchors: list::ANCHORS,
    intermediates: list::INTERMEDIATES,
};

/// The CAs of TPMs built into the processor, a subset of [`CAS`]: Intel's
/// on-die root, and, in a build with the `test-manufacturer` feature, the
/// boot scenarios' test CA, since QEMU's TPM stands for such a TPM there.
/// A TPM whose EK chains only to the other anchors is a chip of its own.
/// No chain reaches Intel's root yet: it runs through a CA each processor
/// holds, which the TPM must offer, and the root is on P-384 (Known debt).
pub const PROCESSOR_CAS: Cas<'static> = Cas {
    anchors: list::PROCESSOR_ANCHORS,
    intermediates: list::INTERMEDIATES,
};

/// Whether `signature` over `signed` is that of one of [`CAS`]'
/// intermediates, and `key` the key of the anchor that issued it. The tests
/// check each of these signatures, so a chain may take them without
/// checking them again, as `strict` must for the P-384 and P-521 ones. A
/// certificate ends with its signature, so only a CA that ends with
/// `signature` is read.
pub(crate) fn signed_by_store(key: &[u8], signed: &[u8], signature: &[u8]) -> bool {
    let Some(ca) = CAS
        .intermediates
        .iter()
        .filter(|der| der.ends_with(signature))
        .filter_map(|der| certificate(der))
        .find(|ca| ca.signed == signed && ca.signature == signature)
    else {
        return false;
    };
    CAS.anchors
        .iter()
        .filter_map(|der| certificate(der))
        .any(|anchor| anchor.key == key && names_anchor(anchor.subject, ca.issuer))
}

/// Whether a CA names `anchor` as `issuer`, as the chain check links them:
/// byte for byte, or once the anchor's `PrintableString` values are written
/// as `UTF8String`.
pub(crate) fn names_anchor(anchor: &[u8], issuer: &[u8]) -> bool {
    anchor == issuer || as_utf8(anchor).is_some_and(|alias| alias == issuer)
}

#[cfg(test)]
mod tests;
