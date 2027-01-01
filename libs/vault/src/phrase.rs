//! 256 random bits as 24 words that a person writes down (`docs/authority.md`, The phrase
//! and A user's recovery key), and the key of the machine that the device phrase gives.
//!
//! `phrase_words.txt` is the English list of BIP39 (MIT, `LICENSES/MIT-bip39.txt`). Only the list is of BIP39: the
//! checksum is another, so a phrase of adkos and one of a wallet are not taken for
//! each other but by a chance of one in 256, and no key is made as BIP39 makes them.
//!
//! What it works with stays on the stack below its caller, who calls it inside
//! [`adkos_crypto::then_wiped`].
//!
//! Attack: `fuzz device_phrase`

use alloc::string::String;

use adkos_crypto::{Secret, derive, sha384};

/// Bytes that a phrase says.
pub const PHRASE: usize = 32;
/// Words of a phrase.
pub const WORDS: usize = 24;
/// Bytes that the key of the machine is made from: 32 of Ed25519, 32 of ML-DSA-65 and
/// 72 of SLH-DSA-SHAKE-192s, as `adkos_sign::root_public_key` takes them.
pub const DEVICE_SEED: usize = 136;

const LIST: &str = include_str!("phrase_words.txt");
/// Letters that tell each word of the list apart.
const ENOUGH: usize = 4;
const LONGEST: usize = 8;
/// Words of the list in a row that no other text is likely to have.
const ROW: usize = 6;
/// What the words say: the phrase and one byte of its digest.
const SAID: usize = PHRASE + 1;
/// Bytes that eight words of 11 bits say.
const GROUP: usize = 11;
/// Where each word of eight lies in the 88 bits that they say.
const PLACES: [u32; 8] = [77, 66, 55, 44, 33, 22, 11, 0];
const WORD: u128 = 0x7ff;

/// What 24 words are for. Each has a checksum of its own, so that whoever types one in
/// the place of the other is told so.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The phrase of the machine.
    Device,
    /// The recovery key of one user.
    User,
}

/// Why a text is not a phrase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Misread {
    /// It has this many words, and not 24.
    Words(usize),
    /// This word, from 1 up, is not in the list.
    Unknown(usize),
    /// Every word is in the list, but some is not the one that was written, or two are
    /// not in their place.
    Mistaken,
    /// They are words of this other kind.
    Other(Kind),
}

/// The words of a phrase, in small letters, with a space between each two.
#[must_use]
pub fn write(phrase: &[u8; PHRASE], kind: Kind) -> Secret<String> {
    let mut said = Secret::<[u8; SAID]>::unfilled();
    for (to, from) in said
        .expose_mut()
        .iter_mut()
        .zip(phrase.iter().chain(&[check(phrase, kind)]))
    {
        *to = *from;
    }
    let longest = WORDS.saturating_mul(LONGEST.saturating_add(1));
    let mut words = Secret::new(String::with_capacity(longest));
    for group in said.expose().as_chunks::<GROUP>().0 {
        let bits = Secret::new(wide(group));
        for place in PLACES {
            let number = bits.expose().wrapping_shr(place) & WORD;
            if !words.expose().is_empty() {
                words.expose_mut().push(' ');
            }
            words.expose_mut().push_str(word(number));
        }
    }
    words
}

/// The phrase that `text` says. Each word may be in capitals or cut to its first four
/// letters or more, and between words there may be numbers and signs, as in a list.
///
/// # Errors
///
/// [`Misread`] tells the person where to look, and nothing of the phrase to anybody who
/// does not know what was typed.
pub fn read(text: &str, kind: Kind) -> Result<Secret<[u8; PHRASE]>, Misread> {
    let count = pieces(text).count();
    if count != WORDS {
        return Err(Misread::Words(count));
    }
    let mut numbers = Secret::new([0_u16; WORDS]);
    for ((place, typed), number) in (1..).zip(pieces(text)).zip(numbers.expose_mut()) {
        *number = find(typed).ok_or(Misread::Unknown(place))?;
    }
    let mut said = Secret::<[u8; SAID]>::unfilled();
    let groups = said.expose_mut().as_chunks_mut::<GROUP>().0;
    for (group, words) in groups.iter_mut().zip(numbers.expose().as_chunks::<8>().0) {
        let bits = words.iter().fold(0_u128, |bits, &word| {
            bits.wrapping_shl(11).wrapping_add(u128::from(word))
        });
        let bits = Secret::new(bits.to_be_bytes());
        for (to, from) in group.iter_mut().rev().zip(bits.expose().iter().rev()) {
            *to = *from;
        }
    }
    let mut phrase = Secret::<[u8; PHRASE]>::unfilled();
    for (to, from) in phrase.expose_mut().iter_mut().zip(said.expose()) {
        *to = *from;
    }
    let is = |kind| said.expose().last() == Some(&check(phrase.expose(), kind));
    let other = match kind {
        Kind::Device => Kind::User,
        Kind::User => Kind::Device,
    };
    if is(kind) {
        Ok(phrase)
    } else if is(other) {
        Err(Misread::Other(other))
    } else {
        Err(Misread::Mistaken)
    }
}

/// Whether `text` may hold a phrase or a part of one: six words of the list in a row,
/// typed in any way that [`read`] takes.
#[must_use]
pub fn is_in(text: &str) -> bool {
    pieces(text).nth(ROW - 1).is_some()
        && pieces(text)
            .scan(0_usize, |row, typed| {
                *row = find(typed).map_or(0, |_| row.saturating_add(1));
                Some(*row)
            })
            .any(|row| row >= ROW)
}

/// What the key of the machine that holds `volume` is made from. The machine keeps only
/// the public half of that key.
#[must_use]
pub fn device_seed(phrase: &[u8; PHRASE], volume: &[u8; 32]) -> Secret<[u8; DEVICE_SEED]> {
    let mut seed = Secret::<[u8; DEVICE_SEED]>::unfilled();
    for (part, bytes) in (0_u8..).zip(seed.expose_mut().chunks_mut(64)) {
        let info = [&b"adkos-crypt5 device key\0"[..], volume, &[part]].concat();
        let made = Secret::new(derive(phrase, &[], &info));
        for (to, from) in bytes.iter_mut().zip(made.expose()) {
            *to = *from;
        }
    }
    seed
}

/// What was typed for each word. A letter of another alphabet stays in its word, which
/// then is not in the list.
fn pieces(text: &str) -> impl Iterator<Item = &str> {
    text.split(|sign: char| {
        sign.is_whitespace() || (sign.is_ascii() && !sign.is_ascii_alphabetic())
    })
    .filter(|piece| !piece.is_empty())
}

/// The byte that catches a mistake in the words.
fn check(phrase: &[u8; PHRASE], kind: Kind) -> u8 {
    let domain: &[u8] = match kind {
        Kind::Device => b"",
        Kind::User => b"adkos-crypt5 user key\0",
    };
    let [first, ..] = sha384(Secret::new([domain, phrase].concat()).expose());
    first
}

fn wide(group: &[u8; GROUP]) -> u128 {
    group.iter().fold(0, |bits, &byte| {
        bits.wrapping_shl(8).wrapping_add(u128::from(byte))
    })
}

/// The word of that number. It reads the whole list, wherever the word is.
fn word(number: u128) -> &'static str {
    (0..).zip(LIST.lines()).fold(
        "",
        |found, (at, word)| {
            if at == number { word } else { found }
        },
    )
}

/// The number of the word that `typed` is. It reads the whole list, wherever the word
/// is, though not every letter of each.
fn find(typed: &str) -> Option<u16> {
    (0..).zip(LIST.lines()).fold(
        None,
        |found, (at, word)| {
            if is(typed, word) { Some(at) } else { found }
        },
    )
}

fn is(typed: &str, word: &str) -> bool {
    typed.eq_ignore_ascii_case(word)
        || (typed.len() >= ENOUGH
            && word
                .get(..typed.len())
                .is_some_and(|start| typed.eq_ignore_ascii_case(start)))
}

#[cfg(test)]
mod tests;
