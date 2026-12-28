//! The keyed hash of the names in a directory.
//!
//! Attack: `libs/fs/src/siphash.rs::the_hash_matches_its_published_vectors`

use adkos_bytes::le;

/// SipHash-2-4 of `bytes`.
pub(crate) fn siphash(key: [u64; 2], bytes: &[u8]) -> u64 {
    fn round(v: &mut [u64; 4]) {
        v[0] = v[0].wrapping_add(v[1]);
        v[1] = v[1].rotate_left(13) ^ v[0];
        v[0] = v[0].rotate_left(32);
        v[2] = v[2].wrapping_add(v[3]);
        v[3] = v[3].rotate_left(16) ^ v[2];
        v[0] = v[0].wrapping_add(v[3]);
        v[3] = v[3].rotate_left(21) ^ v[0];
        v[2] = v[2].wrapping_add(v[1]);
        v[1] = v[1].rotate_left(17) ^ v[2];
        v[2] = v[2].rotate_left(32);
    }
    fn compress(v: &mut [u64; 4], m: u64, rounds: usize) {
        v[3] ^= m;
        for _ in 0..rounds {
            round(v);
        }
        v[0] ^= m;
    }
    let mut v = [
        key[0] ^ 0x736f_6d65_7073_6575,
        key[1] ^ 0x646f_7261_6e64_6f6d,
        key[0] ^ 0x6c79_6765_6e65_7261,
        key[1] ^ 0x7465_6462_7974_6573,
    ];
    let (chunks, rest) = bytes.as_chunks();
    for chunk in chunks {
        compress(&mut v, le::u64(*chunk), 2);
    }
    let mut last = [0; 8];
    for (to, from) in last.iter_mut().zip(rest) {
        *to = *from;
    }
    last[7] = bytes.len().to_le_bytes()[0];
    compress(&mut v, le::u64(last), 2);
    v[2] ^= 0xff;
    for _ in 0..4 {
        round(&mut v);
    }
    v[0] ^ v[1] ^ v[2] ^ v[3]
}

#[test]
fn the_hash_matches_its_published_vectors() {
    let key = [0x0706_0504_0302_0100, 0x0f0e_0d0c_0b0a_0908];
    let message: [u8; 15] = core::array::from_fn(|at| at.to_le_bytes()[0]);
    assert_eq!(siphash(key, &[]), 0x726f_db47_dd0e_0e31);
    assert_eq!(siphash(key, &message), 0xa129_ca61_49be_45e5);
    assert_ne!(siphash(key, b"a"), siphash([0, 0], b"a"));
}
