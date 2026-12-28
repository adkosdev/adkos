extern crate std;

use std::vec::Vec;

use aes::cipher::{BlockEncrypt, KeyInit};

use super::{
    Aes256, Cost, Secret, Sha256, Xts, argon2id, blake2b_keyed, derive, hmac, hmac_sha256,
    hmac_sha384, open, same_bytes, seal, sha256,
};

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

fn counting<const N: usize>() -> [u8; N] {
    core::array::from_fn(|index| index as u8)
}

#[test]
fn aes_256_matches_openssl_and_decrypts() {
    let cipher = Aes256::new(&counting());
    let block = cipher.encrypt(&counting());
    assert_eq!(block.to_vec(), hex("5a6e045708fb7196f02e553d02c3a692"));
    assert_eq!(cipher.decrypt(&block), counting());
}

/// FIPS-197, appendix C.1.
#[test]
fn aes_128_matches_fips_197() {
    let key: [u8; 16] = hex("000102030405060708090a0b0c0d0e0f").try_into().unwrap();
    let plain: [u8; 16] = hex("00112233445566778899aabbccddeeff").try_into().unwrap();
    let mut block = plain.into();
    aes::Aes128Enc::new(&key.into()).encrypt_block(&mut block);
    assert_eq!(block.to_vec(), hex("69c4e0d86a7b0430d8cdb78070b4c55a"));
}

#[test]
fn xts_matches_openssl_and_round_trips() {
    let xts = Xts::new(&counting());
    let plain: Vec<u8> = (0..512u32).map(|index| index as u8).collect();
    let mut data = plain.clone();
    xts.encrypt(5, &mut data);
    assert_eq!(data[..16], hex("f87ca2f29b117c1b024a6ec8e8c5994e"));
    assert_eq!(
        sha256(&data).to_vec(),
        hex("e42dfc0cdfba4b2167b76646959738ed3a9ed53847269fd15a7c578c7ca222cb")
    );
    let mut other = plain.clone();
    xts.encrypt(6, &mut other);
    assert_ne!(other, data);
    xts.decrypt(5, &mut data);
    assert_eq!(data, plain);
}

#[test]
fn hashes_match_reference_values() {
    assert_eq!(
        sha256(b"abc").to_vec(),
        hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );
    assert_eq!(
        sha256(&[b'a'; 1000]).to_vec(),
        hex("41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3")
    );
    let mut keyed = [0; 32];
    blake2b_keyed(
        &mut keyed,
        &core::array::from_fn(|at| at as u8),
        &[b"a", b"bc"],
    );
    assert_eq!(
        keyed.to_vec(),
        hex("d63a32d3e44738d7907f964316c241adaba0abfeabc32349677578a15a203f7f")
    );
    blake2b_keyed(
        &mut keyed,
        &core::array::from_fn(|at| at as u8),
        &[&b"adkos".repeat(50)],
    );
    assert_eq!(
        keyed.to_vec(),
        hex("b7b14ff13e101b9ef0a5da41956ca2b0a40592aaadd07bcb68376aef8324f5fc")
    );
    assert_eq!(
        hmac(
            b"key",
            &[b"The quick brown fox ", b"jumps over the lazy dog"]
        )
        .to_vec(),
        hex(
            "b42af09057bac1e2d41708e48a902e09b5ff7f12ab428a4fe86653c73dd248fb82f948a549f7b791a5b41915ee4d1ec3935357e4e2317250d0372afa2ebeeb3a"
        )
    );
}

#[test]
fn argon2id_matches_the_reference_implementation() {
    for (memory_kib, passes, lanes, expected) in [
        (
            8,
            1,
            1,
            "40bb66e173860c9f5b177b53b6132e374f89f1b72e429216706908b3ef1c592b",
        ),
        (
            64,
            3,
            1,
            "bf7ad7469cd5eefee7cae06c8166c1fd805dd32295d5f4e7fc3cee83cb41ee82",
        ),
        (
            64,
            2,
            4,
            "c60d64c6cd0f7c58f8656fb0ee730a04f4dc16960adf470208c148990b1c956e",
        ),
    ] {
        let mut out = [0; 32];
        let cost = Cost {
            memory_kib,
            passes,
            lanes,
        };
        assert_eq!(
            argon2id(b"password", b"saltsaltsalt", cost, &mut out),
            Ok(())
        );
        assert_eq!(out.to_vec(), hex(expected), "{memory_kib} {passes}");
    }
    let mut long = [0; 100];
    let cost = Cost {
        memory_kib: 32,
        passes: 2,
        lanes: 1,
    };
    assert_eq!(
        argon2id(b"password", b"saltsaltsalt", cost, &mut long),
        Ok(())
    );
    assert_eq!(
        long.to_vec(),
        hex(
            "a0ea49f6474375ffb7e64df1178b4616fa9d856e00b961bce1a6e63ce5dde58aa1b7add92ba386f4a67446ede0ba0df5fc91d143c8f154459558d1c820fd2aed8a0b5c03f0a0412c1f7b6e49c7547a1f1b30b802e277d1b4c4ce2cb0d58565f3a0fdde39"
        )
    );
    let none = Cost {
        memory_kib: 8,
        passes: 0,
        lanes: 1,
    };
    assert_eq!(
        argon2id(b"password", b"saltsalt", none, &mut [0; 32]),
        Err(super::Argon2Refused::BadCost)
    );
    let one_pass = Cost {
        memory_kib: 8,
        passes: 1,
        lanes: 1,
    };
    assert_eq!(
        argon2id(b"password", b"saltsalt", one_pass, &mut [0; 3]),
        Err(super::Argon2Refused::BadCost)
    );
    assert_eq!(
        argon2id(b"password", b"saltsalt", one_pass, &mut [0; 4]),
        Ok(())
    );
    assert_eq!(
        argon2id(b"password", b"salt", one_pass, &mut [0; 32]),
        Err(super::Argon2Refused::BadCost)
    );
    let too_little = Cost {
        memory_kib: 7,
        passes: 1,
        lanes: 1,
    };
    assert_eq!(
        argon2id(b"password", b"saltsalt", too_little, &mut [0; 32]),
        Err(super::Argon2Refused::BadCost)
    );
}

#[test]
fn sealed_data_opens_only_unchanged_with_the_same_key() {
    let key = derive(b"secret", b"salt", b"adkos-test");
    assert_ne!(key, derive(b"secret", b"salt", b"other"));
    let nonce = [7; 16];
    let mut data = *b"user key material, 34 bytes long!!";
    let tag = seal(&key, &nonce, &mut data);
    assert_ne!(&data, b"user key material, 34 bytes long!!");
    let mut tampered = data;
    tampered[3] ^= 1;
    assert!(!open(&key, &nonce, &mut tampered, &tag));
    let mut wrong = data;
    assert!(!open(
        &derive(b"other", b"salt", b"adkos-test"),
        &nonce,
        &mut wrong,
        &tag
    ));
    assert!(open(&key, &nonce, &mut data, &tag));
    assert_eq!(&data, b"user key material, 34 bytes long!!");
}

#[test]
fn sha256_gives_the_same_hash_however_the_input_is_split() {
    let data: Vec<u8> = (0..1000u32).map(|index| index.to_le_bytes()[0]).collect();
    let whole = sha256(&data);
    for split in [0, 1, 55, 56, 63, 64, 65, 999, 1000] {
        let mut hash = Sha256::new();
        hash.update(&data[..split]);
        let copy = hash.clone();
        hash.update(&data[split..]);
        assert_eq!(hash.finish(), whole);
        let mut resumed = copy;
        resumed.update(&data[split..]);
        assert_eq!(resumed.finish(), whole);
    }
}

#[test]
fn same_bytes_needs_the_same_length_and_content() {
    assert!(same_bytes(b"tag", b"tag"));
    assert!(!same_bytes(b"tag", b"tah"));
    assert!(!same_bytes(b"tag", b"tags"));
    assert!(!same_bytes(b"", b"t"));
}

/// RFC 4231, test cases 1 and 6 (a key longer than the block).
#[test]
fn hmac_matches_rfc_4231() {
    let key = [0x0b; 20];
    assert_eq!(
        hmac(&key, &[b"Hi ", b"There"]).to_vec(),
        hex(
            "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854"
        )
    );
    assert_eq!(
        hmac_sha384(&key, &[b"Hi There"]).to_vec(),
        hex(
            "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6"
        )
    );
    assert_eq!(
        hmac_sha256(&key, &[b"Hi There"]).to_vec(),
        hex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
    );
    let long = [0xaa; 131];
    let message: &[u8] = b"Test Using Larger Than Block-Size Key - Hash Key First";
    assert_eq!(
        hmac(&long, &[message]).to_vec(),
        hex(
            "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598"
        )
    );
}

/// The same key as before the switch to `libcrux-hmac`, so no sealed blob
/// or volume changes.
#[test]
fn derive_keeps_its_output() {
    assert_eq!(
        derive(b"secret", b"salt", b"adkos-test").to_vec(),
        hex(
            "8ba2757c3221ab56163f7b03bea78b0b86796dd13fa3c3361ad9ef456aa648a68b52ae1faf1072af74aade4c830c837bc9251aa5f5c65e40415abb6811062260"
        )
    );
}

/// Counts the wipes of the values it is put in.
struct Counted<'a>(&'a core::cell::Cell<u32>);

impl zeroize::Zeroize for Counted<'_> {
    fn zeroize(&mut self) {
        self.0.set(self.0.get() + 1);
    }
}

#[test]
fn a_secret_is_wiped_once_when_dropped() {
    let wipes = core::cell::Cell::new(0);
    let secret = Secret::new(Counted(&wipes));
    assert_eq!(wipes.get(), 0);
    drop(secret);
    assert_eq!(wipes.get(), 1);
}

#[test]
fn a_secret_keeps_its_value_until_dropped() {
    let mut secret = Secret::new([1u8; 4]);
    secret.expose_mut()[0] = 9;
    assert_eq!(secret.expose(), &[9, 1, 1, 1]);
}

/// Argon2id that cannot have its memory says so, apart from a bad cost.
#[test]
#[cfg_attr(
    miri,
    ignore = "Miri stops on an allocation no machine can make, where a real allocator fails it"
)]
fn argon2id_without_its_memory_says_so() {
    let too_much = Cost {
        memory_kib: u32::MAX,
        passes: 1,
        lanes: 1,
    };
    assert_eq!(
        argon2id(b"password", b"saltsalt", too_much, &mut [0; 32]),
        Err(super::Argon2Refused::NoMemory)
    );
    assert_eq!(
        argon2id(b"password", b"salt", too_much, &mut [0; 32]),
        Err(super::Argon2Refused::BadCost)
    );
}

/// Made apart from this code, with Python's `hmac` and `cryptography`.
#[test]
fn bytes_sealed_alike_match_ones_made_apart() {
    let key = core::array::from_fn(|at| u8::try_from(at).unwrap());
    let mut data = vec![b'a'; 33];
    let tag = super::seal_alike(&key, &mut data);
    assert_eq!(
        Vec::from(tag),
        hex("fdb63bce0ef2be7069de8b24119db3758a82dc67f2d7c518bc51623bdbdd5837")
    );
    assert_eq!(
        data,
        hex("036b245df527b406a2516db92ad754f93d0d857470ae388dc0142bba78465465fe")
    );
}

/// The same bytes give the same result, and what is not genuine is wiped.
#[test]
fn bytes_sealed_alike_open_and_a_changed_one_leaves_zeros() {
    let key = core::array::from_fn(|at| u8::try_from(at).unwrap());
    for len in [0, 1, 16, 33] {
        let clear = vec![0x61; len];
        let mut data = clear.clone();
        let tag = super::seal_alike(&key, &mut data);
        let mut again = clear.clone();
        assert_eq!(super::seal_alike(&key, &mut again), tag);
        assert_eq!(again, data);
        let mut wrong = tag;
        wrong[31] ^= 1;
        assert!(!super::open_alike(&key, &mut again, &wrong));
        assert_eq!(again, vec![0; len]);
        assert!(super::open_alike(&key, &mut data, &tag));
        assert_eq!(data, clear);
    }
}

/// The counter is one number of 128 bits, highest byte first.
#[test]
fn the_counter_carries_through_all_its_bytes() {
    let after = |first: [u8; 16]| {
        let mut data = [0; 32];
        super::counter(&[7; 32], &first, &mut data);
        <[u8; 16]>::try_from(&data[16..]).unwrap()
    };
    let block = |number: u128| super::Aes256::new(&[7; 32]).encrypt(&number.to_be_bytes());
    for first in [0, 0xff, u128::from(u64::MAX), u128::MAX] {
        assert_eq!(after(first.to_be_bytes()), block(first.wrapping_add(1)));
    }
}
