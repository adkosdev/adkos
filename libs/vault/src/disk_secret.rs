//! What a person types to open the disk: a password, or a recovery code as
//! it is shown to them, whose groups each catch a typing mistake.
//!
//! Attack: `mutants libs/vault/src/*.rs`

use alloc::vec::Vec;

use adkos_crypto::Secret;

use crate::common::is_common;

/// The shortest password of the disk or of an account.
pub const MIN_PIN: usize = 8;
/// The shortest one that needs no digit.
const LONG_PIN: usize = 14;
/// The random bytes of a recovery code or of a server's disk secret.
pub const CODE: usize = 32;
const GROUPS: usize = 8;
const GROUP_DIGITS: usize = 2 * CODE / GROUPS;
/// A code as shown: eight groups of eight hex digits and a check digit,
/// joined by `-`.
pub const CODE_TEXT: usize = GROUPS * (GROUP_DIGITS + 1) + GROUPS - 1;

/// A PIN, in UTF-8, of at least `MIN_PIN` characters, with a digit when it has under
/// `LONG_PIN`, that is not a common one (`common`), so
/// Argon2id has more than a few thousand guesses to slow down.
#[must_use]
pub fn strong_pin(pin: &[u8]) -> bool {
    let characters = pin
        .iter()
        .filter(|&&byte| !matches!(byte, 0x80..=0xBF))
        .count();
    characters >= MIN_PIN
        && (characters >= LONG_PIN || pin.iter().any(u8::is_ascii_digit))
        && !is_common(pin)
}

/// The check digit of a group's digits (Luhn mod 16), which catches any one
/// changed digit and any two swapped neighbours but `0` and `f`.
fn check_digit(digits: &[u8]) -> u8 {
    let sum = digits
        .iter()
        .rev()
        .enumerate()
        .fold(0_u8, |sum, (at, &digit)| {
            let addend = if at % 2 == 0 {
                digit.saturating_mul(2)
            } else {
                digit
            };
            sum.saturating_add(addend / 16).saturating_add(addend % 16)
        });
    16_u8.saturating_sub(sum % 16) % 16
}

/// `code` as shown to the person: [`CODE_TEXT`] characters.
#[must_use]
pub fn code_text(code: &[u8; CODE]) -> Secret<[u8; CODE_TEXT]> {
    let mut text = Secret::new([b'-'; CODE_TEXT]);
    let groups = text.expose_mut().chunks_mut(GROUP_DIGITS + 2);
    for (places, bytes) in groups.zip(code.as_chunks::<{ CODE / GROUPS }>().0) {
        let mut held = Secret::<[u8; GROUP_DIGITS]>::unfilled();
        let nibbles = bytes.iter().flat_map(|byte| [byte >> 4, byte & 0xf]);
        for (digit, nibble) in held.expose_mut().iter_mut().zip(nibbles) {
            *digit = nibble;
        }
        let digits = held.expose();
        let shown = digits.iter().copied().chain([check_digit(digits)]);
        for (place, digit) in places.iter_mut().zip(shown) {
            *place = super::hex(digit);
        }
    }
    text
}

/// The bytes of a code typed as [`code_text`] shows it, in either case, or
/// `None` when its shape is wrong or a group fails its check digit.
#[must_use]
pub fn parse_code(text: &[u8]) -> Option<Secret<[u8; CODE]>> {
    if text.len() != CODE_TEXT {
        return None;
    }
    let mut code = Secret::<[u8; CODE]>::unfilled();
    let mut groups = text.split(|&byte| byte == b'-');
    for bytes in code.expose_mut().as_chunks_mut::<{ CODE / GROUPS }>().0 {
        let group = groups
            .next()
            .filter(|group| group.len() == GROUP_DIGITS + 1)?;
        let mut held = Secret::<[u8; GROUP_DIGITS + 1]>::unfilled();
        for (digit, &byte) in held.expose_mut().iter_mut().zip(group) {
            *digit = hex_digit(byte)?;
        }
        let (check, digits) = held.expose().split_last()?;
        if check_digit(digits) != *check {
            return None;
        }
        for (byte, &[high, low]) in bytes.iter_mut().zip(digits.as_chunks::<2>().0) {
            *byte = high << 4 | low;
        }
    }
    Some(code)
}

fn hex_digit(byte: u8) -> Option<u8> {
    let lower = byte.to_ascii_lowercase();
    super::HEX_DIGITS
        .iter()
        .position(|&digit| digit == lower)
        .and_then(|value| u8::try_from(value).ok())
}

/// What was typed at the disk prompt as the volume's slots take it: a
/// recovery code in its shown form, anything else as typed.
#[must_use]
pub fn as_shown(typed: &str) -> Secret<Vec<u8>> {
    let Some(code) = parse_code(typed.as_bytes()) else {
        return Secret::new(Vec::from(typed.as_bytes()));
    };
    Secret::new(code_text(code.expose()).expose().to_vec())
}

#[cfg(test)]
mod tests;
