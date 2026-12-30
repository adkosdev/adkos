//! Signed envelopes as a hostile store, mirror or file may hand them over:
//! the fuzzer's bytes are opened as a package, and also XORed
//! into an envelope that a known key signed. Opening must not panic, an
//! envelope that opens must seal back to the same bytes, and no change to
//! the signed envelope may leave the key's signature counting. They are read
//! as a key record too.
#![no_main]

use std::num::NonZeroUsize;
use std::sync::LazyLock;

use adkos_signed::{
    Document, Envelope, Kind, MAX_ENVELOPE, MAX_MESSAGE, MAX_ROOT, PublicKey, Root, Signature,
    Signers, Suite, open,
};
use adkos_wire::{Bytes, Record};
use libfuzzer_sys::fuzz_target;

const ROOT: &[u8] = b"\x0d\0\0\0a root record";

struct Package;

impl Record for Package {
    type Value<'a> = Bytes<'a, MAX_ROOT>;
    const DOMAIN: &'static [u8] = b"adkos-record-1\0fuzz-1\0Package\0";
    const LEVELS: std::ops::RangeInclusive<u32> = 1..=2;
}

impl Root for Package {
    const KIND: Kind = Kind::Package;
}

static KEY: LazyLock<Vec<u8>> = LazyLock::new(|| {
    let mut record = (Suite::Hybrid as u16).to_le_bytes().to_vec();
    record.extend_from_slice(&adkos_sign::public_key(&[3; adkos_sign::SEED]));
    record
});

/// An envelope over [`ROOT`] signed by [`KEY`].
static SIGNED: LazyLock<Vec<u8>> = LazyLock::new(|| {
    let key = PublicKey::read(&KEY).unwrap();
    let document = Document::<Package>::new(1, ROOT).unwrap();
    let id = key.id();
    let mut buffer = [0; MAX_MESSAGE];
    let message = document.message(&id, &mut buffer).unwrap();
    let bytes = adkos_sign::sign(&[3; adkos_sign::SEED], message).unwrap();
    let mut signatures = [Signature {
        suite: Suite::Hybrid as u16,
        key_id: &id,
        bytes: &bytes,
    }];
    let mut out = vec![0; MAX_ENVELOPE];
    let len = document.seal(&mut signatures, &mut out).unwrap();
    out.truncate(len);
    assert!(is_signed(&open(&out).unwrap()));
    out
});

fn is_signed(envelope: &Envelope<'_, Package>) -> bool {
    let key = [PublicKey::read(&KEY).unwrap()];
    let signers = Signers::new(&key).unwrap();
    envelope.signed(&signers, NonZeroUsize::MIN).is_ok()
}

fn reseals_to_the_same_bytes(data: &[u8]) {
    let Ok(envelope) = open::<Package>(data) else {
        return;
    };
    let mut signatures: Vec<Signature<'_>> = envelope.signatures().collect();
    let mut out = vec![0; data.len()];
    let document = envelope.unverified();
    let len = document.seal(&mut signatures, &mut out).unwrap();
    assert_eq!(&out[..len], data);
    if let Ok(Bytes(content)) = document.read() {
        assert!(content.len() <= MAX_ROOT);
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
    if let Ok(envelope) = open(&changed) {
        assert!(!is_signed(&envelope));
    }
}

fn is_one_key_with_itself(data: &[u8]) {
    if let Ok(key) = PublicKey::read(data) {
        assert!(key.shares_part_with(&key));
        assert!(Signers::new(&[key, key]).is_err());
    }
}

fuzz_target!(|data: &[u8]| {
    is_one_key_with_itself(data);
    reseals_to_the_same_bytes(data);
    changes_are_never_signed(data);
});
