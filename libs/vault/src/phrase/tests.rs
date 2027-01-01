//! Without Miri: this code has no `unsafe`, and each word reads the whole list,
//! which takes Miri minutes.
#![cfg(not(miri))]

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
    digest
        .iter()
        .take(16)
        .fold(0, |number, &byte| (number << 8) | u128::from(byte))
}

/// Made apart from this code, with the `hashlib` and `hmac` of Python.
#[test]
fn a_known_phrase_gives_known_words_and_a_known_seed() {
    let phrase = core::array::from_fn(|at| u8::try_from(at).unwrap());
    assert_eq!(
        *write(&phrase, Kind::Device).expose(),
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
    let zeros = write(&[0; PHRASE], Kind::Device);
    let zeros = zeros.expose();
    assert_eq!(*zeros, slowly(&[0; PHRASE]));
    assert_eq!(zeros.matches("abandon ").count(), 23);
    assert!(!zeros.ends_with(" art"), "that is the checksum of BIP39");
    let ones = write(&[0xff; PHRASE], Kind::Device);
    assert_eq!(*ones.expose(), slowly(&[0xff; PHRASE]));
    assert_eq!(ones.expose().matches("zoo ").count(), 23);
}

#[test]
fn a_person_may_type_it_in_other_ways() {
    let phrase = core::array::from_fn(|at| u8::try_from(at * 7).unwrap());
    let words = write(&phrase, Kind::Device).expose().clone();
    let short: Vec<_> = words
        .split(' ')
        .map(|word| word.get(..ENOUGH).unwrap_or(word))
        .collect();
    let numbered: Vec<_> = (1..)
        .zip(words.split(' '))
        .map(|(at, word)| std::format!("{at}.{word}"))
        .collect();
    for text in [
        words.to_uppercase(),
        words.replace(' ', "\r\n\t "),
        std::format!("  {words} "),
        short.join(" "),
        words.replace(' ', ", ") + ".",
        words.replace(' ', "-"),
        words.replace(' ', "\u{a0}"),
        numbered.join(" "),
    ] {
        assert!(read(&text, Kind::Device).is_ok_and(|read| *read.expose() == phrase));
    }
}

#[test]
fn a_mistake_says_where_it_is() {
    let words = write(&[0; PHRASE], Kind::Device).expose().clone();
    let misread = |text: &str| read(text, Kind::Device).err();
    assert_eq!(misread(""), Some(Misread::Words(0)));
    assert_eq!(misread(&words.repeat(2)), Some(Misread::Words(47)));
    assert_eq!(
        misread(&"a ".repeat(1_000_000)),
        Some(Misread::Words(1_000_000))
    );
    for wrong in ["aba", "abandoned", "abandox", "ábandon", "abandonment"] {
        let text = words.replacen("abandon", wrong, 1);
        assert_eq!(misread(&text), Some(Misread::Unknown(1)), "{wrong}");
    }
    let last = words.rfind(' ').unwrap();
    let text = [&words[..last], " zzz"].concat();
    assert_eq!(misread(&text), Some(Misread::Unknown(24)));
    let other = words.replacen("abandon", "ability", 1);
    assert_eq!(misread(&other), Some(Misread::Mistaken));
}

/// The last word says the last 3 bits of the phrase and the 8 of the checksum.
#[test]
fn only_one_checksum_is_right() {
    let phrase = core::array::from_fn(|at| u8::try_from(at).unwrap());
    let words = write(&phrase, Kind::Device).expose().clone();
    let (first, last) = words.rsplit_once(' ').unwrap();
    let number = list().iter().position(|word| *word == last).unwrap();
    let same_bits = list().chunks(256).nth(number / 256).unwrap().to_vec();
    let read: Vec<_> = same_bits
        .into_iter()
        .filter(
            |word| match read(&[first, " ", word].concat(), Kind::Device) {
                Ok(_) => true,
                Err(misread) => {
                    let other = Misread::Other(Kind::User);
                    assert!(misread == Misread::Mistaken || misread == other);
                    false
                }
            },
        )
        .collect();
    assert_eq!(read, [last]);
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
    #[test]
    fn what_is_written_is_read_again(phrase: [u8; PHRASE]) {
        let words = write(&phrase, Kind::Device).expose().clone();
        prop_assert_eq!(&words, &slowly(&phrase));
        prop_assert!(read(&words, Kind::Device).is_ok_and(|read| *read.expose() == phrase));
    }
}

#[test]
fn the_words_of_one_kind_are_known_in_the_place_of_the_other() {
    let phrase = core::array::from_fn(|at| u8::try_from(at).unwrap());
    let words = |kind| write(&phrase, kind).expose().clone();
    let (device, user) = (words(Kind::Device), words(Kind::User));
    assert_eq!(
        device.rsplit_once(' ').unwrap().0,
        user.rsplit_once(' ').unwrap().0
    );
    let domain = [&b"adkos-crypt5 user key\0"[..], &phrase].concat();
    assert_eq!(check(&phrase, Kind::User), sha384(&domain)[0]);
    for (kind, mine, other, theirs) in [
        (Kind::Device, &device, Kind::User, &user),
        (Kind::User, &user, Kind::Device, &device),
    ] {
        assert!(read(mine, kind).is_ok_and(|read| *read.expose() == phrase));
        assert_eq!(read(theirs, kind).err(), Some(Misread::Other(other)));
    }
}

#[test]
fn a_text_with_six_words_in_a_row_may_hold_a_phrase() {
    let words = write(&[7; PHRASE], Kind::User);
    let typed: Vec<_> = words.expose().split(' ').collect();
    for between in [" ", "/", "|", "=", " 2) "] {
        assert!(is_in(&typed.join(between)));
        assert!(is_in(&typed[9..15].join(between)));
        assert!(!is_in(&typed[9..14].join(between)));
    }
    let broken = [&typed[..5], &["the"], &typed[5..10]].concat();
    assert!(!is_in(&broken.join(" ")));
    for line in [
        "",
        "cp the-old-draft-for-our-board.txt the-new-draft-for-our-board.txt",
        "ls disk | where size > 3 | sort size desc | pick name size | first 3",
    ] {
        assert!(!is_in(line), "{line}");
    }
}
