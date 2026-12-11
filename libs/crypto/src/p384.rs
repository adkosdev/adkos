//! NIST P-384: ECDSA verification with SHA-384 digests, on the shared curve
//! code of [`crate::ec`].

use crate::ec::{Curve, Limbs, Modulus};

const PRIME: Limbs<6> = [
    0x0000_0000_ffff_ffff,
    0xffff_ffff_0000_0000,
    0xffff_ffff_ffff_fffe,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
];
const PRIME_ONE: Limbs<6> = [0xffff_ffff_0000_0001, 0x0000_0000_ffff_ffff, 1, 0, 0, 0];
const PRIME_SQUARED_RADIX: Limbs<6> = [
    0xffff_fffe_0000_0001,
    0x0000_0002_0000_0000,
    0xffff_fffe_0000_0000,
    0x0000_0002_0000_0000,
    1,
    0,
];
const ORDER: Limbs<6> = [
    0xecec_196a_ccc5_2973,
    0x581a_0db2_48b0_a77a,
    0xc763_4d81_f437_2ddf,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
];
const ORDER_ONE: Limbs<6> = [
    0x1313_e695_333a_d68d,
    0xa7e5_f24d_b74f_5885,
    0x389c_b27e_0bc8_d220,
    0,
    0,
    0,
];
const ORDER_SQUARED_RADIX: Limbs<6> = [
    0x2d31_9b24_19b4_09a9,
    0xff3d_81e5_df1a_a419,
    0xbc3e_483a_fcb8_2947,
    0xd40d_4917_4aab_1cc5,
    0x3fb0_5b7a_2826_6895,
    0x0c84_ee01_2b39_bf21,
];
/// `b * R mod p`.
const B: Limbs<6> = [
    0x0811_8871_9d41_2dcc,
    0xf729_add8_7a4c_32ec,
    0x77f2_209b_1920_022e,
    0xe337_4bee_9493_8ae2,
    0xb62b_21f4_1f02_2094,
    0xcd08_114b_604f_bff9,
];
const GENERATOR: [Limbs<6>; 2] = [
    [
        0x3a54_5e38_7276_0ab7,
        0x5502_f25d_bf55_296c,
        0x59f7_41e0_8254_2a38,
        0x6e1d_3b62_8ba7_9b98,
        0x8eb1_c71e_f320_ad74,
        0xaa87_ca22_be8b_0537,
    ],
    [
        0x7a43_1d7c_90ea_0e5f,
        0x0a60_b1ce_1d7e_819d,
        0xe9da_3113_b5f0_b8c0,
        0xf8f4_1dbd_289a_147c,
        0x5d9e_98bf_9292_dc29,
        0x3617_de4a_9626_2c6f,
    ],
];

pub(crate) const P384: Curve<6> = Curve {
    field: Modulus::new(PRIME, PRIME_ONE, PRIME_SQUARED_RADIX),
    order: Modulus::new(ORDER, ORDER_ONE, ORDER_SQUARED_RADIX),
    b: B,
    generator: GENERATOR,
};

/// Whether `(r, s)` (big-endian) is a valid ECDSA signature of `digest` under
/// `public` (`x || y`, big-endian), as FIPS 186-5 verifies it. `digest` is the
/// message's hash as a 384-bit number: a SHA-384 digest as it is, a shorter
/// one such as SHA-256 with zeros before it, a longer one cut to its leftmost
/// 48 bytes. Any input, even malformed, gives `false` rather than a panic.
/// This takes variable time, as its inputs are public.
#[must_use]
pub fn p384_verify(public: &[u8; 96], digest: &[u8; 48], r: &[u8; 48], s: &[u8; 48]) -> bool {
    P384.verify(public, digest, r, s)
}
