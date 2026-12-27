//! Checks that no branch and no memory address depends on a secret, on any CPU: each secret is
//! marked uninitialised for `MemorySanitizer`, which stops the test at the first branch or memory
//! access whose condition or address is computed from it. Results are marked initialised again
//! before they are read. This is the method of `ctgrind` and of `BoringSSL`'s constant-time checks.
//!
//! It sees what the code does, not what the CPU does with it: a variable-time instruction, or a
//! branch the code generator adds after the sanitizer ran, shows only on the clock, which
//! `tests/timing.rs` measures every night. `cargo xtask secret-flow` builds it under
//! `MemorySanitizer`; elsewhere the marks do nothing and the tests only run the primitives.
//!
//! Miri skips it: without the sanitizer it only runs the primitives, which their unit tests already
//! run under Miri, and in a fraction of the time.
//!
//! P-256 is left to the clock: `libcrux-p256` answers whether the secret is in range, a bit that
//! is public by design, and the first branch on it would stop the test.

#![cfg(not(miri))]
#![allow(
    clippy::indexing_slicing,
    reason = "the leaky references index on purpose"
)]

use std::hint::black_box;

use adkos_crypto::{Aes256, TAG, Xts};

#[cfg(adkos_msan)]
unsafe extern "C" {
    /// Marks `size` bytes at `address` as uninitialised (`MemorySanitizer`'s interface).
    fn __msan_poison(address: *const u8, size: usize);
    /// Marks `size` bytes at `address` as initialised.
    fn __msan_unpoison(address: *const u8, size: usize);
    /// The offset of the first uninitialised byte of the `size` at `address`, or -1.
    fn __msan_test_shadow(address: *const u8, size: usize) -> isize;
}

/// A secret of `N` bytes the sanitizer follows. Its value does not matter, only where it flows.
fn secret<const N: usize>() -> [u8; N] {
    let value = black_box([0x42; N]);
    #[cfg(adkos_msan)]
    // SAFETY: the range is the `N` bytes of `value`, which lives on this stack frame.
    unsafe {
        __msan_poison(value.as_ptr(), N);
    }
    value
}

/// Declares `value`, a result computed from a secret, public, as handing it on would. Fails if no
/// byte of it is marked, as then the secret never reached the primitive.
fn public<T>(value: T) {
    #[cfg(adkos_msan)]
    // SAFETY: both ranges are the bytes of `value`, which lives on this stack frame.
    unsafe {
        let bytes = (&raw const value).cast();
        assert!(
            __msan_test_shadow(bytes, size_of::<T>()) >= 0,
            "the result does not depend on the secret"
        );
        __msan_unpoison(bytes, size_of::<T>());
    }
    black_box(value);
}

#[test]
fn the_aes_256_key_schedule_follows_no_key() {
    public(Aes256::new(&secret::<32>()).encrypt(&[1; 16]));
}

#[test]
fn cfb_follows_no_key_or_data() {
    let mut data = [1; 40];
    adkos_crypto::aes128_cfb_encrypt(&secret::<16>(), &mut data);
    public(data);
    let mut data: [u8; 40] = secret();
    adkos_crypto::aes128_cfb_encrypt(&[0x42; 16], &mut data);
    public(data);
}

#[test]
fn encryption_and_decryption_follow_no_block() {
    let cipher = Aes256::new(&[0x42; 32]);
    public(cipher.encrypt(&secret::<16>()));
    public(cipher.decrypt(&secret::<16>()));
}

#[test]
fn sector_encryption_follows_no_key_or_data() {
    let mut sector = [0; 512];
    Xts::new(&secret::<64>()).encrypt(0, &mut sector);
    public(sector);
    let mut sector: [u8; 512] = secret();
    Xts::new(&[0x42; 64]).decrypt(7, &mut sector);
    public(sector);
}

#[test]
fn hashes_follow_no_input() {
    public(adkos_sign::sha512(&secret::<64>()));
    public(adkos_crypto::sha256(&secret::<64>()));
    let mut out = [0; 32];
    adkos_crypto::blake2b_keyed(&mut out, &secret(), &[&secret::<64>()]);
    public(out);
}

#[test]
fn hmac_follows_no_key() {
    public(adkos_crypto::hmac(&secret::<32>(), &[b"message"]));
}

#[test]
fn sealing_follows_no_key_or_data() {
    let mut data = [0; 64];
    public(adkos_crypto::seal(&secret::<64>(), &[0; 16], &mut data));
    public(data);
    let mut data: [u8; 64] = secret();
    public(adkos_crypto::seal(&[0x42; 64], &[0; 16], &mut data));
    public(data);
}

#[test]
fn tag_comparison_follows_no_tag() {
    public(adkos_crypto::tags_match(&secret::<TAG>(), &[0x42; TAG]));
}

/// Only the Ed25519 half of the signing seed is followed: ML-DSA signing repeats until a candidate
/// passes its bounds, as FIPS 204 specifies, so it branches on the seed by design.
#[test]
fn ed25519_signing_follows_no_seed() {
    let mut seed = [0; adkos_sign::SEED];
    seed[..32].copy_from_slice(&secret::<32>());
    public(adkos_sign::sign(&seed, b"message"));
}

/// What a leaky reference prints just before its leak, so that `cargo xtask secret-flow` counts
/// only a report that comes after it.
const LEAK_FOLLOWS: &str = "secret-flow: the leak follows";

/// The check is only worth something if it sees a leak: `cargo xtask secret-flow` runs this one
/// alone and fails unless the sanitizer stops it.
#[test]
#[ignore = "must fail; run by cargo xtask secret-flow"]
fn leaky_reference_branch() {
    let key = secret::<1>();
    eprintln!("{LEAK_FOLLOWS}");
    if key[0] & 1 == 1 {
        black_box(1);
    }
}

/// As above, for a table lookup on the secret.
#[test]
#[ignore = "must fail; run by cargo xtask secret-flow"]
fn leaky_reference_lookup() {
    let table = black_box([7u8; 256]);
    let key = secret::<1>();
    eprintln!("{LEAK_FOLLOWS}");
    black_box(table[usize::from(key[0])]);
}
