extern crate std;

use std::format;

use aes::cipher::{BlockEncrypt, KeyInit};

use super::{Aes256, Xts};

#[test]
fn debug_hides_the_keys() {
    let key = [0x42; 64];
    assert_eq!(format!("{:?}", Xts::new(&key)), "Xts { .. }");
    assert_eq!(format!("{:?}", Aes256::new(&[0x42; 32])), "Aes256 { .. }");
}

#[test]
fn xts_ignores_a_partial_tail_and_differs_per_unit() {
    let xts = Xts::new(&[7; 64]);
    let mut data = [1u8; 40];
    xts.encrypt(0, &mut data);
    assert_eq!(data[32..], [1; 8]);
    let mut other = [1u8; 40];
    xts.encrypt(1, &mut other);
    assert_ne!(data[..32], other[..32]);
    assert_ne!(data[..16], data[16..32]);
    xts.decrypt(0, &mut data);
    assert_eq!(data, [1; 40]);
}

/// CFB as SP 800-38A defines it: each block is the data xored with the
/// cipher of the previous ciphertext block, the first with a zero IV.
fn cfb_by_definition(key: &[u8; 16], data: &[u8]) -> std::vec::Vec<u8> {
    let cipher = aes::Aes128Enc::new(key.into());
    let mut register = [0; 16];
    let mut out = std::vec::Vec::new();
    for block in data.chunks(16) {
        let mut stream = register.into();
        cipher.encrypt_block(&mut stream);
        let encrypted: std::vec::Vec<u8> = block.iter().zip(stream).map(|(b, s)| b ^ s).collect();
        register[..encrypted.len()].copy_from_slice(&encrypted);
        out.extend_from_slice(&encrypted);
    }
    out
}

#[test]
fn cfb_follows_its_definition_for_every_length() {
    let key = [0x2b; 16];
    for len in 0..=48u8 {
        let plain: std::vec::Vec<u8> = (0..len).collect();
        let mut data = plain.clone();
        super::aes128_cfb_encrypt(&key, &mut data);
        assert_eq!(data, cfb_by_definition(&key, &plain), "{len}");
    }
}
