//! What a fake TPM, or a device on the TPM's bus, answers: the fuzzer's bytes
//! go to every reader of a response (the endorsement key certificate's
//! among them) and of a sealed blob, and as changes to
//! a real `Unseal` answer authenticated under a known session. The readers
//! must not panic, an answer under a session key the fuzzer does not know is
//! never accepted, and no changed answer passes its HMAC.
#![no_main]

use std::sync::LazyLock;

use adkos_tpm::endorsement::{Creation, certified};
use adkos_tpm::{Hash, Profile, Session, revocation};
use libfuzzer_sys::fuzz_target;

const SESSIONS: u16 = 0x8002;
const UNSEAL: u32 = 0x15e;
const ENCRYPT: u8 = 0x40;
const SECRET: &[u8] = b"sealed machine secret";
const NONCE: &[u8] = &[5; 32];
const REVOCATION: revocation::Index<'_> = revocation::Index {
    handle: revocation::HANDLES[0],
    writer: &[0x77; 34],
    reference: &[0x55; 32],
};
const PROFILES: [Profile; 2] = [
    Profile {
        hash: Hash::Sha256,
        aes: 128,
    },
    Profile {
        hash: Hash::Sha384,
        aes: 256,
    },
];

/// A session whose key the fuzzer never sees.
static SESSION: LazyLock<Session> = LazyLock::new(|| Session {
    handle: 0x0300_0000,
    hash: Hash::Sha256,
    key: adkos_crypto::Secret::new(vec![0x5a; 32]),
    nonce: NONCE.to_vec(),
});

fn hmac(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut padded = key.to_vec();
    padded.resize(64, 0);
    let masked = |mask: u8| padded.iter().map(|byte| byte ^ mask).collect::<Vec<_>>();
    let inner = Hash::Sha256.digest(&[&masked(0x36)[..], &parts.concat()].concat());
    Hash::Sha256.digest(&[masked(0x5c), inner].concat())
}

fn sized(bytes: &[u8]) -> Vec<u8> {
    let len = u16::try_from(bytes.len()).unwrap();
    [&len.to_be_bytes()[..], bytes].concat()
}

/// An `Unseal` answer to [`SESSION`]: `data` is sent as the TPM sends it,
/// already masked, so it reads back as something, not as [`SECRET`].
static UNSEAL_ANSWER: LazyLock<Vec<u8>> = LazyLock::new(|| {
    let fresh = [9; 32];
    let parameters = sized(SECRET);
    let rp_hash = Hash::Sha256
        .digest(&[&0u32.to_be_bytes()[..], &UNSEAL.to_be_bytes(), &parameters].concat());
    let proof = hmac(SESSION.key.expose(), &[&rp_hash, &fresh, NONCE, &[ENCRYPT]]);
    let parameter_size = u32::try_from(parameters.len()).unwrap().to_be_bytes();
    let tail = [
        &parameter_size[..],
        &parameters,
        &sized(&fresh),
        &[ENCRYPT],
        &sized(&proof),
    ]
    .concat();
    let len = u32::try_from(10 + tail.len()).unwrap();
    [
        &SESSIONS.to_be_bytes()[..],
        &len.to_be_bytes(),
        &0u32.to_be_bytes(),
        &tail,
    ]
    .concat()
});

/// The readers of the endorsement key certificate: a size or buffer they
/// accept stays within the largest certificate, and a piece is exactly as
/// long as asked.
fn check_certificate_answers(data: &[u8]) {
    use adkos_tpm::certificate::{MAX_SIZE, buffer_max, piece, stored_size};
    if let Ok(buffer) = buffer_max(data) {
        assert!((1..=MAX_SIZE).contains(&buffer));
    }
    if let Ok(Some(size)) = stored_size(data) {
        assert!((1..=MAX_SIZE).contains(&size));
    }
    for len in [1, 512, MAX_SIZE] {
        if let Ok(bytes) = piece(data, len) {
            assert_eq!(bytes.len(), usize::from(len));
        }
    }
}

fn check_plain_answers(data: &[u8]) {
    let _ = adkos_tpm::expected_len(data);
    let _ = adkos_tpm::done(data);
    let _ = adkos_tpm::handle(data);
    let _ = adkos_tpm::banks(data);
    for hash in [Hash::Sha256, Hash::Sha384] {
        let _ = adkos_tpm::started(data, hash);
    }
    let _ = adkos_tpm::lockout_owned(data);
    let _ = adkos_tpm::counter_is_genuine(data);
    let _ = adkos_tpm::counter_is_new(data);
    let _ = adkos_tpm::plain_release(data);
    let _ = revocation::is_taken(data);
    let _ = adkos_tpm::unpin(data);
    let _ = adkos_tpm::load(0x8100_0001, data);
    let _ = adkos_tpm::recorded_manager(data);
    let _ = Creation::read(data).map(|creation| creation.certify(1, 2));
    check_certificate_answers(data);
    for profile in PROFILES {
        if let Ok(values) = adkos_tpm::pcr_values(data, profile.hash) {
            assert!(
                values
                    .iter()
                    .all(|value| value.len() == profile.hash.size())
            );
        }
        let _ = adkos_tpm::primary_key(data, profile);
        let _ = adkos_tpm::signing_modulus(data, profile.hash);
    }
    let mut random = [0; 40];
    let _ = adkos_tpm::mix_random(&mut random, |_| Ok::<_, ()>(data.to_vec()));
}

fn check_forged_answers(data: &[u8]) {
    let session = &*SESSION;
    assert!(adkos_tpm::unsealed(data, session, NONCE).is_err());
    assert!(adkos_tpm::created(data, session, NONCE).is_err());
    assert!(adkos_tpm::lockout_changed(data, session, NONCE).is_err());
    assert!(adkos_tpm::signature(data, session, NONCE).is_err());
    assert!(adkos_tpm::counter_value(data, session, NONCE).is_err());
    assert!(adkos_tpm::secret_proved(data, session, NONCE).is_err());
    assert!(adkos_tpm::release_values(data, session, NONCE).is_err());
    assert!(revocation::bits(data, session, NONCE).is_err());
    assert_ne!(certified(data, &[0x5a; 32], &[]), Ok(true));
    assert!(REVOCATION.begin().done(data, session, NONCE).is_err());
}

/// The real answer with the fuzzer's bytes XORed in from a chosen place and
/// cut or lengthened to a chosen length: only the answer itself unseals.
fn check_changed_answer(data: &[u8]) {
    let Some((&[at, len], changes)) = data.split_first_chunk::<2>() else {
        return;
    };
    let mut answer = UNSEAL_ANSWER.clone();
    let at = usize::from(at) % answer.len();
    for (byte, change) in answer[at..].iter_mut().zip(changes) {
        *byte ^= change;
    }
    answer.resize(usize::from(len) % (UNSEAL_ANSWER.len() + 8), 0);
    if adkos_tpm::unsealed(&answer, &SESSION, NONCE).is_ok() {
        assert_eq!(answer, *UNSEAL_ANSWER, "a changed answer passed its HMAC");
    }
}

fuzz_target!(|data: &[u8]| {
    assert!(adkos_tpm::unsealed(&UNSEAL_ANSWER, &SESSION, NONCE).is_ok());
    check_plain_answers(data);
    check_forged_answers(data);
    check_changed_answer(data);
});
