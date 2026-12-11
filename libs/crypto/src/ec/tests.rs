use alloc::vec::Vec;

use super::{Curve, Modulus};
use crate::p256::P256;
use crate::p384::P384;
use crate::p521::P521;
use crate::{p256_verify, p384_verify, p521_verify, sha256, sha384, sha512};

mod vectors;

use vectors::{
    CAVP_P256, CAVP_P384, CAVP_P521, Vector, WYCHEPROOF_P256, WYCHEPROOF_P384, WYCHEPROOF_P521,
};

fn hex<const N: usize>(text: &str) -> [u8; N] {
    let bytes = bytes(text);
    bytes.try_into().unwrap()
}

fn bytes(text: &str) -> Vec<u8> {
    (0..text.len() / 2)
        .map(|index| u8::from_str_radix(&text[index * 2..index * 2 + 2], 16).unwrap())
        .collect()
}

/// `one` must be `R mod m`, `R^2 mod m` must turn 1 into it, and a few
/// values times their inverses must give 1.
fn check_modulus<const N: usize>(modulus: &Modulus<N>) {
    let mut unit = [0; N];
    unit[0] = 1;
    assert_eq!(modulus.plain(modulus.one()), unit);
    assert_eq!(modulus.montgomery(unit), modulus.one());
    for seed in [2u64, 3, 0xdead_beef, u64::MAX] {
        let value = modulus.montgomery(core::array::from_fn(|limb| {
            seed.rotate_left(u32::try_from(limb).unwrap() * 7)
        }));
        assert_eq!(modulus.mul(value, modulus.invert(value)), modulus.one());
    }
}

#[test]
fn montgomery_constants_are_right_for_every_curve() {
    check_modulus(&P256.field);
    check_modulus(&P256.order);
    check_modulus(&P384.field);
    check_modulus(&P384.order);
    check_modulus(&P521.field);
    check_modulus(&P521.order);
}

/// The order `n` of the P-521 group, from SEC 2.
const P521_ORDER: &str = "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409";

/// P-521's numbers fill 521 of the 576 bits of nine limbs, so an `N`-limb
/// value can exceed twice the order: `reduce` must still give the
/// remainder. `2^576 - 1 mod n` was computed apart from this crate, with
/// Python's integers.
#[test]
fn p521_reduces_values_far_above_the_order() {
    let order = &P521.order;
    let expected = from_hex::<9>(concat!(
        "000000000000000000000000000000000000000000000000000000000000000002d73cbc",
        "3e206834ca4019ff5b847b2d17e2251b23bb31dc28a2482470b763cdfb7fffffffffffff",
    ));
    assert_eq!(order.reduce([u64::MAX; 9]), expected);
    let n = from_hex::<9>(&alloc::format!("{P521_ORDER:0>144}"));
    assert_eq!(order.reduce(n), [0; 9]);
    let mut above = n;
    above[0] += 5;
    let mut five = [0; 9];
    five[0] = 5;
    assert_eq!(order.reduce(above), five);
}

/// The little-endian limbs of the big-endian number in `text`.
fn from_hex<const N: usize>(text: &str) -> [u64; N] {
    super::field::from_bytes(&bytes(text)).unwrap()
}

fn public<const N: usize>(curve: &Curve<N>, secret: &str) -> Option<Vec<u8>> {
    let point = curve.public(&bytes(secret))?;
    let mut encoded = alloc::vec![0; N * 16];
    super::write_point(&point, &mut encoded);
    Some(encoded)
}

#[test]
fn p384_multiples_of_the_generator() {
    let generator = concat!(
        "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7",
        "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f",
    );
    let small = |k: u8| alloc::format!("{k:096x}");
    assert_eq!(public(&P384, &small(1)), Some(bytes(generator)));
    assert_eq!(
        public(&P384, &small(2)),
        Some(bytes(concat!(
            "08d999057ba3d2d969260045c55b97f089025959a6f434d651d207d19fb96e9e4fe0e86ebe0e64f85b96a9c75295df61",
            "8e80f1fa5b1b3cedb7bfe8dffd6dba74b275d875bc6cc43e904e505f256ab4255ffd43e94d39e22d61501e700a940e80",
        )))
    );
    assert_eq!(
        public(&P384, &small(3)),
        Some(bytes(concat!(
            "077a41d4606ffa1464793c7e5fdc7d98cb9d3910202dcd06bea4f240d3566da6b408bbae5026580d02d7e5c70500c831",
            "c995f7ca0b0c42837d0bbe9602a9fc998520b41c85115aa5f7684c0edc111eacc24abd6be4b5d298b65f28600a2f1df1",
        )))
    );
    let last = "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52972";
    assert_eq!(
        public(&P384, last),
        Some(bytes(concat!(
            "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7",
            "c9e821b569d9d390a26167406d6d23d6070be242d765eb831625ceec4a0f473ef59f4e30e2817e6285bce2846f15f1a0",
        )))
    );
    let order = "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973";
    assert_eq!(public(&P384, order), None);
    assert_eq!(public(&P384, &small(0)), None);
}

/// The key of RFC 6979 A.2.6.
const RFC_6979_P384_SECRET: &str = "6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d896d5724e4c70a825f872c9ea60d2edf5";
const RFC_6979_P384_PUBLIC: &str = concat!(
    "ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e06aae5286b300c64def8f0ea9055866064a254515480bc13",
    "8015d9b72d7d57244ea8ef9ac0c621896708a59367f9dfb9f54ca84b3f1c9db1288b231c3ae0d4fe7344fd2533264720",
);
/// The key of RFC 6979 A.2.5.
const RFC_6979_P256_PUBLIC: &str = concat!(
    "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6",
    "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299",
);

#[test]
fn p384_derives_the_rfc_6979_public_key() {
    assert_eq!(
        public(&P384, RFC_6979_P384_SECRET),
        Some(bytes(RFC_6979_P384_PUBLIC))
    );
}

/// The digest of `message` as a 48-byte number: a SHA-256 digest gets 16
/// zero bytes before it.
fn padded_sha256(message: &[u8]) -> [u8; 48] {
    let mut digest = [0; 48];
    digest[16..].copy_from_slice(&sha256(message));
    digest
}

#[test]
fn verifies_the_rfc_6979_signatures() {
    let p256 = |message: &[u8], r, s| {
        p256_verify(
            &hex(RFC_6979_P256_PUBLIC),
            &sha256(message),
            &hex(r),
            &hex(s),
        )
    };
    assert!(p256(
        b"sample",
        "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716",
        "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8"
    ));
    assert!(p256(
        b"test",
        "f1abb023518351cd71d881567b1ea663ed3efcf6c5132b354f28d3b0b7d38367",
        "019f4113742a2b14bd25926b49c649155f267e60d3814b4c0cc84250e46f0083"
    ));
    let p384 =
        |digest: &[u8; 48], r, s| p384_verify(&hex(RFC_6979_P384_PUBLIC), digest, &hex(r), &hex(s));
    assert!(p384(
        &sha384(b"sample"),
        "94edbb92a5ecb8aad4736e56c691916b3f88140666ce9fa73d64c4ea95ad133c81a648152e44acf96e36dd1e80fabe46",
        "99ef4aeb15f178cea1fe40db2603138f130e740a19624526203b6351d0a3a94fa329c145786e679e7b82c71a38628ac8"
    ));
    assert!(p384(
        &sha384(b"test"),
        "8203b63d3c853e8d77227fb377bcf7b7b772e97892a80f36ab775d509d7a5feb0542a7f0812998da8f1dd3ca3cf023db",
        "ddd0760448d42d8a43af45af836fce4de8be06b485e9b61b827c2f13173923e06a739f040649a667bf3b828246baa5a5"
    ));
    assert!(p384(
        &padded_sha256(b"sample"),
        "21b13d1e013c7fa1392d03c5f99af8b30c570c6f98d4ea8e354b63a21d3daa33bde1e888e63355d92fa2b3c36d8fb2cd",
        "f3aa443fb107745bf4bd77cb3891674632068a10ca67e3d45db2266fa7d1feebefdc63eccd1ac42ec0cb8668a4fa0ab0"
    ));
    assert!(!p384(
        &padded_sha256(b"test"),
        "21b13d1e013c7fa1392d03c5f99af8b30c570c6f98d4ea8e354b63a21d3daa33bde1e888e63355d92fa2b3c36d8fb2cd",
        "f3aa443fb107745bf4bd77cb3891674632068a10ca67e3d45db2266fa7d1feebefdc63eccd1ac42ec0cb8668a4fa0ab0"
    ));
}

fn p256_vector(vector: &Vector) -> bool {
    p256_verify(
        &hex(vector.public),
        &sha256(&bytes(vector.message)),
        &hex(vector.r),
        &hex(vector.s),
    )
}

fn p521_vector(vector: &Vector) -> bool {
    p521_verify(
        &hex(vector.public),
        &sha512(&bytes(vector.message)),
        &hex(vector.r),
        &hex(vector.s),
    )
}

fn p384_vector(vector: &Vector) -> bool {
    p384_verify(
        &hex(vector.public),
        &sha384(&bytes(vector.message)),
        &hex(vector.r),
        &hex(vector.s),
    )
}

fn check_vectors(vectors: &[Vector], verify: fn(&Vector) -> bool) {
    for vector in vectors {
        assert_eq!(verify(vector), vector.valid, "{}", vector.source);
    }
}

#[test]
#[cfg_attr(miri, ignore = "thirty signature checks take many minutes under Miri")]
fn p256_matches_the_nist_vectors() {
    check_vectors(CAVP_P256, p256_vector);
}

#[test]
#[cfg_attr(miri, ignore = "thirty signature checks take many minutes under Miri")]
fn p384_matches_the_nist_vectors() {
    check_vectors(CAVP_P384, p384_vector);
}

#[test]
#[cfg_attr(miri, ignore = "thirty signature checks take many minutes under Miri")]
fn p521_matches_the_nist_vectors() {
    check_vectors(CAVP_P521, p521_vector);
}

#[test]
#[cfg_attr(
    miri,
    ignore = "dozens of signature checks take many minutes under Miri"
)]
fn p521_matches_the_wycheproof_edge_cases() {
    check_vectors(WYCHEPROOF_P521, p521_vector);
}

#[test]
#[cfg_attr(
    miri,
    ignore = "dozens of signature checks take many minutes under Miri"
)]
fn p256_matches_the_wycheproof_edge_cases() {
    check_vectors(WYCHEPROOF_P256, p256_vector);
}

#[test]
#[cfg_attr(
    miri,
    ignore = "dozens of signature checks take many minutes under Miri"
)]
fn p384_matches_the_wycheproof_edge_cases() {
    check_vectors(WYCHEPROOF_P384, p384_vector);
}

/// Calls `check` with `value` changed in each of its bits in turn.
fn each_flip<const L: usize>(value: [u8; L], mut check: impl FnMut([u8; L])) {
    for index in 0..L * 8 {
        let mut changed = value;
        changed[index / 8] ^= 1 << (index % 8);
        check(changed);
    }
}

type Verify<const KEY: usize, const DIGEST: usize, const SIZE: usize> =
    fn(&[u8; KEY], &[u8; DIGEST], &[u8; SIZE], &[u8; SIZE]) -> bool;

/// Flips every bit of the key, digest, `r` and `s` of a valid signature in
/// turn: none of the results may verify, nor panic.
fn rejects_every_flipped_bit<const KEY: usize, const DIGEST: usize, const SIZE: usize>(
    vector: &Vector,
    digest: [u8; DIGEST],
    verify: Verify<KEY, DIGEST, SIZE>,
) {
    let key: [u8; KEY] = hex(vector.public);
    let (r, s) = (hex(vector.r), hex(vector.s));
    assert!(verify(&key, &digest, &r, &s));
    each_flip(key, |key| assert!(!verify(&key, &digest, &r, &s)));
    each_flip(digest, |digest| assert!(!verify(&key, &digest, &r, &s)));
    each_flip(r, |r| assert!(!verify(&key, &digest, &r, &s)));
    each_flip(s, |s| assert!(!verify(&key, &digest, &r, &s)));
}

fn first_valid(vectors: &[Vector]) -> &Vector {
    vectors.iter().find(|vector| vector.valid).unwrap()
}

#[test]
#[cfg_attr(miri, ignore = "a thousand signature checks take hours under Miri")]
fn p256_rejects_every_changed_bit() {
    let vector = first_valid(CAVP_P256);
    rejects_every_flipped_bit(vector, sha256(&bytes(vector.message)), p256_verify);
}

#[test]
#[cfg_attr(miri, ignore = "two thousand signature checks take hours under Miri")]
fn p384_rejects_every_changed_bit() {
    let vector = first_valid(CAVP_P384);
    rejects_every_flipped_bit(vector, sha384(&bytes(vector.message)), p384_verify);
}

#[test]
#[cfg_attr(miri, ignore = "thousands of signature checks take hours under Miri")]
fn p521_rejects_every_changed_bit() {
    let vector = first_valid(CAVP_P521);
    rejects_every_flipped_bit(vector, sha512(&bytes(vector.message)), p521_verify);
}

/// Multiples of the P-521 generator, padded to nine limbs: `1 * G` is the
/// generator of SEC 2, `(n - 1) * G` is its negation `(x, p - y)`, and `0`
/// and `n` are refused as secrets.
#[test]
fn p521_multiples_of_the_generator() {
    let pad = |number: &str| alloc::format!("{number:0>144}");
    let x = "00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66";
    let y = "011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650";
    let minus_y = "00e7c6d6958765c43ffba375a04bd382e426670abbb6a864bb97e85042e8d8c199d368118d66a10bd9bf3aaf46fec052f89ecac38f795d8d3dbf77416b89602e99af";
    let last = "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386408";
    let generator = bytes(&(pad(x) + &pad(y)));
    assert_eq!(public(&P521, &pad("1")), Some(generator));
    let negated = bytes(&(pad(x) + &pad(minus_y)));
    assert_eq!(public(&P521, &pad(last)), Some(negated));
    assert_eq!(public(&P521, &pad(P521_ORDER)), None);
    assert_eq!(public(&P521, &pad("0")), None);
}

/// A key off the curve, with a coordinate not below the prime, or all zeros
/// (which would stand for the point at infinity) never verifies, nor do
/// `r` or `s` of zero or the group order.
#[test]
fn rejects_malformed_keys_and_signatures() {
    let vector = first_valid(CAVP_P256);
    let (digest, r, s) = (sha256(&bytes(vector.message)), hex(vector.r), hex(vector.s));
    let order = hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
    let key: [u8; 64] = hex(vector.public);
    let mut high = key;
    high[..32].fill(0xff);
    for bad in [high, [0; 64], [0xff; 64]] {
        assert!(!p256_verify(&bad, &digest, &r, &s));
    }
    for bad in [[0; 32], order, [0xff; 32]] {
        assert!(!p256_verify(&key, &digest, &bad, &s));
        assert!(!p256_verify(&key, &digest, &r, &bad));
    }
    assert!(!p384_verify(&[0; 96], &[0; 48], &[0; 48], &[0; 48]));
    assert!(!p521_verify(&[0; 132], &[0; 64], &[0; 66], &[0; 66]));
    assert!(!p521_verify(
        &[0xff; 132],
        &[0xff; 64],
        &[0xff; 66],
        &[0xff; 66]
    ));
}

/// A digest above the P-256 group order, signed apart from this crate with
/// Python's `cryptography`: the digest is reduced modulo the order first.
#[test]
fn p256_verifies_a_digest_above_the_order() {
    let public = hex(concat!(
        "424b742dc917baf3b4c0b5ccfa2bba1463be3028ace9d8ef034a3b50e7da2aca",
        "3333ace5df766f12fb0d684c11747dab14f0852974150fd33ae544ef3987b8ae"
    ));
    let r = hex("72cb6831897aff3b0790497239b50bab60b12b06050099574695c5fa9a845a2c");
    let s = hex("836295fe75c7533f1bb358ac7f2ed61ddf36190d34d6b92671000fc4bcc510f3");
    assert!(p256_verify(&public, &[0xff; 32], &r, &s));
    assert!(!p256_verify(&public, &[0xfe; 32], &r, &s));
}
