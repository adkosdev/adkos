//! The file with the phrase of a server: any bytes are read or refused without a panic, and
//! what is read opens only with the secrets that closed it, whatever they are.
#![no_main]

use adkos_crypto::Secret;
use adkos_vault::sealed_phrase::{FILE, Shared, close, read};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((secrets, file)) = data.split_first_chunk::<64>() else {
        return;
    };
    let Some(sealed) = read(file) else {
        return;
    };
    assert_eq!(file.len(), FILE);
    let shared = |changed: u8| {
        let half = |at: usize| core::array::from_fn(|byte| secrets[at + byte]);
        let mut x25519: [u8; 32] = half(0);
        x25519[0] ^= changed;
        Shared {
            x25519: Secret::new(x25519),
            ml_kem: Secret::new(half(32)),
        }
    };
    assert!(sealed.open(&shared(0)).is_none() || sealed.open(&shared(1)).is_none());
    let closed = close(&[1; 32], &sealed.names, sealed.sent, &shared(0), &[2; 16]);
    let again = read(&closed).expect("it was just closed");
    assert_eq!((again.names, again.sent), (sealed.names, sealed.sent));
    assert!(
        again
            .open(&shared(0))
            .is_some_and(|phrase| *phrase.expose() == [1; 32])
    );
    assert!(again.open(&shared(1)).is_none());
});
