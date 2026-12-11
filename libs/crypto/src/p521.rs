//! NIST P-521 (SEC 2 `secp521r1`): ECDSA verification with SHA-512 digests,
//! on the shared curve code of [`crate::ec`]. Its numbers fill 521 bits of
//! nine 64-bit limbs; the public functions take them as 66 big-endian bytes,
//! and pad them to 72 with leading zeros for the curve code.

use crate::ec::{Curve, Limbs, Modulus};

/// The bytes of a P-521 number: 521 bits, rounded up.
const SIZE: usize = 66;
/// The bytes of nine limbs, which the curve code reads.
const PADDED: usize = 72;

/// `p = 2^521 - 1`, a Mersenne prime: only 9 bits of the top limb are set.
const PRIME: Limbs<9> = [
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0x0000_0000_0000_01ff,
];
/// `R mod p = 2^576 mod (2^521 - 1) = 2^55`.
const PRIME_ONE: Limbs<9> = [0x0080_0000_0000_0000, 0, 0, 0, 0, 0, 0, 0, 0];
/// `R^2 mod p = 2^110`.
const PRIME_SQUARED_RADIX: Limbs<9> = [0, 0x0000_4000_0000_0000, 0, 0, 0, 0, 0, 0, 0];
const ORDER: Limbs<9> = [
    0xbb6f_b71e_9138_6409,
    0x3bb5_c9b8_899c_47ae,
    0x7fcc_0148_f709_a5d0,
    0x5186_8783_bf2f_966b,
    0xffff_ffff_ffff_fffa,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0xffff_ffff_ffff_ffff,
    0x0000_0000_0000_01ff,
];
const ORDER_ONE: Limbs<9> = [
    0xfb80_0000_0000_0000,
    0x28a2_4824_70b7_63cd,
    0x17e2_251b_23bb_31dc,
    0xca40_19ff_5b84_7b2d,
    0x02d7_3cbc_3e20_6834,
    0,
    0,
    0,
    0,
];
const ORDER_SQUARED_RADIX: Limbs<9> = [
    0x137c_d04d_cf15_dd04,
    0xf707_badc_e554_7ea3,
    0x12a7_8d38_7945_73ff,
    0xd372_1ef5_57f7_5e06,
    0xdd6e_23d8_2e49_c7db,
    0xcff3_d142_b775_6e3e,
    0x5bcc_6d61_a8e5_67bc,
    0x2d8e_03d1_492d_0d45,
    0x0000_0000_0000_003d,
];
/// `b * R mod p`.
const B: Limbs<9> = [
    0x8014_654f_ae58_6387,
    0x78f7_a28f_ea35_a81f,
    0x839a_b9ef_c41e_961a,
    0xbd8b_2960_5e9d_d8df,
    0xf0ab_0c9c_a8f6_3f49,
    0xf9dc_5a44_c8c7_7884,
    0x7751_6d39_2dcc_d98a,
    0x0fc9_4d10_d05b_42a0,
    0x0000_0000_0000_004d,
];
const GENERATOR: [Limbs<9>; 2] = [
    [
        0xf97e_7e31_c2e5_bd66,
        0x3348_b3c1_856a_429b,
        0xfe1d_c127_a2ff_a8de,
        0xa14b_5e77_efe7_5928,
        0xf828_af60_6b4d_3dba,
        0x9c64_8139_053f_b521,
        0x9e3e_cb66_2395_b442,
        0x858e_06b7_0404_e9cd,
        0x0000_0000_0000_00c6,
    ],
    [
        0x88be_9476_9fd1_6650,
        0x353c_7086_a272_c240,
        0xc550_b901_3fad_0761,
        0x97ee_7299_5ef4_2640,
        0x17af_bd17_273e_662c,
        0x98f5_4449_579b_4468,
        0x5c8a_5fb4_2c7d_1bd9,
        0x3929_6a78_9a3b_c004,
        0x0000_0000_0000_0118,
    ],
];

pub(crate) const P521: Curve<9> = Curve {
    field: Modulus::new(PRIME, PRIME_ONE, PRIME_SQUARED_RADIX),
    order: Modulus::new(ORDER, ORDER_ONE, ORDER_SQUARED_RADIX),
    b: B,
    generator: GENERATOR,
};

/// `number` with zeros before it, up to the width of nine limbs.
fn padded<const L: usize>(number: &[u8; L]) -> [u8; PADDED] {
    let mut wide = [0; PADDED];
    wide[PADDED - L..].copy_from_slice(number);
    wide
}

/// The point `x || y` with each coordinate padded to nine limbs.
fn padded_point(public: &[u8; 2 * SIZE]) -> [u8; 2 * PADDED] {
    let mut wide = [0; 2 * PADDED];
    let (x, y) = public.split_at(SIZE);
    wide[PADDED - SIZE..PADDED].copy_from_slice(x);
    wide[2 * PADDED - SIZE..].copy_from_slice(y);
    wide
}

/// Whether `(r, s)` (big-endian) is a valid ECDSA signature of `digest` under
/// `public` (`x || y`, big-endian), as FIPS 186-5 verifies it. `digest` is the
/// message's hash as a number: ECDSA takes the leftmost 521 bits of a hash,
/// which is the whole of a SHA-512 digest, and a shorter one such as SHA-384
/// with zeros before it. Any input, even malformed, gives `false` rather than
/// a panic. This takes variable time, as its inputs are public.
#[must_use]
pub fn p521_verify(public: &[u8; 132], digest: &[u8; 64], r: &[u8; 66], s: &[u8; 66]) -> bool {
    P521.verify(
        &padded_point(public),
        &padded(digest),
        &padded(r),
        &padded(s),
    )
}
