//! NIST P-256: Diffie–Hellman in constant time, and ECDSA verification with
//! SHA-256 digests, on the shared curve code of [`crate::ec`].

use crate::ec::{Curve, Limbs, Modulus, write_point};

const PRIME: Limbs<4> = [
    0xffff_ffff_ffff_ffff,
    0x0000_0000_ffff_ffff,
    0,
    0xffff_ffff_0000_0001,
];
const PRIME_ONE: Limbs<4> = [
    1,
    0xffff_ffff_0000_0000,
    0xffff_ffff_ffff_ffff,
    0x0000_0000_ffff_fffe,
];
const PRIME_SQUARED_RADIX: Limbs<4> = [
    3,
    0xffff_fffb_ffff_ffff,
    0xffff_ffff_ffff_fffe,
    0x0000_0004_ffff_fffd,
];
const ORDER: Limbs<4> = [
    0xf3b9_cac2_fc63_2551,
    0xbce6_faad_a717_9e84,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_0000_0000,
];
const ORDER_ONE: Limbs<4> = [
    0x0c46_353d_039c_daaf,
    0x4319_0552_58e8_617b,
    0,
    0x0000_0000_ffff_ffff,
];
const ORDER_SQUARED_RADIX: Limbs<4> = [
    0x8324_4c95_be79_eea2,
    0x4699_799c_49bd_6fa6,
    0x2845_b239_2b6b_ec59,
    0x66e1_2d94_f3d9_5620,
];
/// `b * R mod p`.
const B: Limbs<4> = [
    0xd89c_df62_29c4_bddf,
    0xacf0_05cd_7884_3090,
    0xe5a2_20ab_f721_2ed6,
    0xdc30_061d_0487_4834,
];
const GENERATOR: [Limbs<4>; 2] = [
    [
        0xf4a1_3945_d898_c296,
        0x7703_7d81_2deb_33a0,
        0xf8bc_e6e5_63a4_40f2,
        0x6b17_d1f2_e12c_4247,
    ],
    [
        0xcbb6_4068_37bf_51f5,
        0x2bce_3357_6b31_5ece,
        0x8ee7_eb4a_7c0f_9e16,
        0x4fe3_42e2_fe1a_7f9b,
    ],
];

pub(crate) const P256: Curve<4> = Curve {
    field: Modulus::new(PRIME, PRIME_ONE, PRIME_SQUARED_RADIX),
    order: Modulus::new(ORDER, ORDER_ONE, ORDER_SQUARED_RADIX),
    b: B,
    generator: GENERATOR,
};

fn encode(point: &[Limbs<4>; 2]) -> [u8; 64] {
    let mut bytes = [0; 64];
    write_point(point, &mut bytes);
    bytes
}

/// The public point `secret * G` as `x || y`, big-endian, or `None` when the
/// secret is 0 or not below the group order.
#[must_use]
pub fn p256_public(secret: &[u8; 32]) -> Option<[u8; 64]> {
    P256.public(secret).map(|point| encode(&point))
}

/// The x coordinate of `secret * peer`, or `None` when the secret is out of
/// range or `peer` (`x || y`, big-endian) is not a point on the curve.
#[must_use]
pub fn p256_shared(secret: &[u8; 32], peer: &[u8; 64]) -> Option<[u8; 32]> {
    let point = encode(&P256.shared(secret, peer)?);
    let mut x = [0; 32];
    x.copy_from_slice(&point[..32]);
    Some(x)
}

/// Whether `(r, s)` (big-endian) is a valid ECDSA signature of `digest` under
/// `public` (`x || y`, big-endian), as FIPS 186-5 verifies it. `digest` is the
/// message's hash as a 256-bit number: a SHA-256 digest as it is, a shorter
/// one with zeros before it, a longer one cut to its leftmost 32 bytes. Any
/// input, even malformed, gives `false` rather than a panic. This takes
/// variable time, as its inputs are public.
#[must_use]
pub fn p256_verify(public: &[u8; 64], digest: &[u8; 32], r: &[u8; 32], s: &[u8; 32]) -> bool {
    P256.verify(public, digest, r, s)
}

/// Left out of Miri: this arithmetic has no `unsafe` for Miri to check, and
/// its vectors take hours there.
#[cfg(test)]
#[cfg(not(miri))]
mod tests;
