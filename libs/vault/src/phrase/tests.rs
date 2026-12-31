extern crate std;

use std::collections::BTreeSet;
use std::string::String;
use std::vec::Vec;

use adkos_crypto::sha256;
use proptest::prelude::*;

use super::*;

fn list() -> Vec<&'static str> {
    LIST.lines().collect()
}

#[test]
fn the_list_is_the_english_one_of_bip39() {
    assert_eq!(
        start(&sha256(LIST.as_bytes())),
        0x2f5e_ed53_a472_7b4b_f888_0d8f_3f19_9efc
    );
    assert_eq!(list().len(), 2048);
    let starts: BTreeSet<_> = list()
        .iter()
        .map(|word| word.get(..ENOUGH).unwrap_or(word))
        .collect();
    assert_eq!(starts.len(), 2048);
    assert_eq!(list().iter().map(|word| word.len()).max(), Some(LONGEST));
}

/// The first 16 bytes of a digest, as one number.
fn start(digest: &[u8]) -> u128 {
    u128::from_be_bytes(*digest.first_chunk().unwrap())
}

/// Made apart from this code, with the `hashlib` and `hmac` of Python.
#[test]
fn a_known_phrase_gives_known_words_and_a_known_seed() {
    let phrase = core::array::from_fn(|at| u8::try_from(at).unwrap());
    assert_eq!(
        *write(&phrase).expose(),
        "abandon amount liar amount expire adjust cage candy arch gather drum bullet \
         absurd math era live bid rhythm alien crouch range attend journey woman"
    );
    let seed = device_seed(&phrase, &[9; 32]);
    assert_eq!(
        start(&sha384(seed.expose())),
        0xb5fa_e15c_7435_35b8_a484_243e_7ebe_4882
    );
}

/// The words made one bit after another, as the document says.
fn slowly(phrase: &[u8; PHRASE]) -> String {
    let digest = sha384(phrase);
    let bits: Vec<usize> = phrase
        .iter()
        .chain(&digest[..1])
        .flat_map(|byte| (0..8).rev().map(move |bit| usize::from(byte >> bit) & 1))
        .collect();
    let words: Vec<_> = bits
        .chunks(11)
        .map(|word| list()[word.iter().fold(0, |number, bit| (number << 1) | bit)])
        .collect();
    words.join(" ")
}

#[test]
fn a_phrase_is_what_the_document_says() {
    let zeros = write(&[0; PHRASE]);
    let zeros = zeros.expose();
    assert_eq!(*zeros, slowly(&[0; PHRASE]));
    assert_eq!(zeros.matches("abandon ").count(), 23);
    assert!(!zeros.ends_with(" art"), "that is the checksum of BIP39");
    let ones = write(&[0xff; PHRASE]);
    assert_eq!(*ones.expose(), slowly(&[0xff; PHRASE]));
    assert_eq!(ones.expose().matches("zoo ").count(), 23);
}

#[test]
fn a_person_may_type_it_in_other_ways() {
    let phrase = core::array::from_fn(|at| u8::try_from(at * 7).unwrap());
    let words = write(&phrase).expose().clone();
    let short: Vec<_> = words
        .split(' ')
        .map(|word| word.get(..ENOUGH).unwrap_or(word))
        .collect();
    for text in [
        words.to_uppercase(),
        words.replace(' ', "\r\n\t "),
        std::format!("  {words} "),
        short.join(" "),
    ] {
        assert!(read(&text).is_ok_and(|read| *read.expose() == phrase));
    }
}

#[test]
fn a_mistake_says_where_it_is() {
    let words = write(&[0; PHRASE]).expose().clone();
    let misread = |text: &str| read(text).err();
    assert_eq!(misread(""), Some(Misread::Words(0)));
    assert_eq!(misread(&words.repeat(2)), Some(Misread::Words(47)));
    assert_eq!(
        misread(&"a ".repeat(1_000_000)),
        Some(Misread::Words(1_000_000))
    );
    for wrong in ["aba", "abandoned", "abandox", "ábandon", "abandon1", "act1"] {
        let text = words.replacen("abandon", wrong, 1);
        assert_eq!(misread(&text), Some(Misread::Unknown(1)), "{wrong}");
    }
    let last = words.rfind(' ').unwrap();
    let text = [&words[..last], " zzz"].concat();
    assert_eq!(misread(&text), Some(Misread::Unknown(24)));
    let other = words.replacen("abandon", "ability", 1);
    assert_eq!(misread(&other), Some(Misread::Mistaken));
}

#[test]
fn the_key_of_the_machine_depends_on_the_phrase_and_the_volume() {
    let seed = |phrase, volume| *device_seed(&[phrase; PHRASE], &[volume; 32]).expose();
    let part = |part: u8| {
        let info = [&b"adkos-crypt5 device key\0"[..], &[9; 32], &[part]].concat();
        derive(&[2; PHRASE], &[], &info)
    };
    let expected = [part(0), part(1), part(2)].concat();
    assert_eq!(seed(2, 9)[..], expected[..DEVICE_SEED]);
    assert_ne!(seed(2, 9), seed(3, 9));
    assert_ne!(seed(2, 9), seed(2, 8));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(if cfg!(miri) { 1 } else { 256 }))]
    #[test]
    fn what_is_written_is_read_again(phrase: [u8; PHRASE]) {
        let words = write(&phrase).expose().clone();
        prop_assert_eq!(&words, &slowly(&phrase));
        prop_assert!(read(&words).is_ok_and(|read| *read.expose() == phrase));
    }
}
