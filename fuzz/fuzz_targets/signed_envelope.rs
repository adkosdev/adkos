//! Signed envelopes as a hostile store, mirror or file may hand them over:
//! the fuzzer's bytes are opened as every kind of document, and also XORed
//! into an envelope that a known key signed. Opening must not panic, an
//! envelope that opens must seal back to the same bytes, and no change to
//! the signed envelope may leave the key's signature counting.
#![no_main]

use std::sync::LazyLock;

use adkos_signed::{Kind, MAX_ENVELOPE, PublicKey, Signature, Signers, Suite, open, seal};
use libfuzzer_sys::fuzz_target;

const ROOT: &[u8] = b"a root record of a package";
const KINDS: [Kind; 9] = [
    Kind::Package,
    Kind::Profile,
    Kind::IndexRoot,
    Kind::IndexTargets,
    Kind::IndexSnapshot,
    Kind::IndexTimestamp,
    Kind::Lineage,
    Kind::Advisory,
    Kind::Script,
];

static KEY: LazyLock<Vec<u8>> = LazyLock::new(|| {
    let mut record = (Suite::Hybrid as u16).to_le_bytes().to_vec();
    record.extend_from_slice(&adkos_sign::public_key(&[3; adkos_sign::SEED]));
    record
});

/// An envelope over [`ROOT`] signed by [`KEY`].
static SIGNED: LazyLock<Vec<u8>> = LazyLock::new(|| {
    let key = PublicKey::read(&KEY).unwrap();
    let mut buffer = vec![0; 64 + ROOT.len()];
    let message = adkos_signed::message(Kind::Package, ROOT, &mut buffer).unwrap();
    let bytes = adkos_sign::sign(&[3; adkos_sign::SEED], message).unwrap();
    let id = key.id();
    let mut signatures = [Signature {
        suite: Suite::Hybrid as u16,
        key_id: &id,
        bytes: &bytes,
    }];
    let mut out = vec![0; MAX_ENVELOPE];
    let len = seal(Kind::Package, ROOT, &mut signatures, &mut out).unwrap();
    out.truncate(len);
    out
});

fn reseals_to_the_same_bytes(data: &[u8]) {
    for kind in KINDS {
        let Ok(envelope) = open(data, kind) else {
            continue;
        };
        let mut signatures: Vec<Signature<'_>> = envelope.signatures().collect();
        let mut out = vec![0; data.len()];
        let len = seal(kind, envelope.root, &mut signatures, &mut out).unwrap();
        assert_eq!(&out[..len], data);
    }
}

fn changes_are_never_signed(data: &[u8]) {
    let Some((&at, mask)) = data.split_first() else {
        return;
    };
    let mut changed = SIGNED.clone();
    let start = usize::from(at) * changed.len() / 256;
    let mut touched = false;
    for (byte, flip) in changed[start..].iter_mut().zip(mask) {
        *byte ^= flip;
        touched |= *flip != 0;
    }
    if !touched {
        return;
    }
    let key = [PublicKey::read(&KEY).unwrap()];
    if let Ok(envelope) = open(&changed, Kind::Package) {
        assert_eq!(envelope.signed_by(&Signers::new(&key).unwrap()), 0);
    }
}

fuzz_target!(|data: &[u8]| {
    reseals_to_the_same_bytes(data);
    changes_are_never_signed(data);
});
