//! Passwords that people use often, which someone who can try them offline
//! tries first. `common_passwords.txt` has the first 10,000 of the list that
//! `zxcvbn` 3.1.0 carries (MIT, `LICENSES/MIT-zxcvbn.txt`), `adkos`, the
//! alphabet and two walks over the keyboard, each from its first letter to its
//! last and as [`plain`] leaves it, in order and without those under
//! [`SHORTEST`].
//!
//! Attack: `mutants libs/vault/src/*.rs`

#[cfg(not(miri))]
const COMMON: &str = include_str!("common_passwords.txt");
/// The words the tests need, since Miri takes a minute over them all.
#[cfg(miri)]
const COMMON: &str = "abcdefghijklmnopqrstuvwxyz\nadkos\naib2ced\ndakota\nhello\n\
    iloveyou\ninternet\norange\npassword\nq2weear\nqaz2wsx\nqazawsx\n\
    qwertyuiopasdfghjklzxcvbnm\nsunshine\ntigger\ntrustno\nwelcome";
/// With fewer characters than these from its first letter to its last, a
/// password is little more than digits.
const SHORTEST: usize = 3;

/// Whether `password` is a common one, or one with other capitals, with digits
/// and signs around it or with them in the place of the letters they resemble.
/// So is one that from its first letter to its last repeats itself or has under
/// [`SHORTEST`] characters. It copies nothing of the password.
#[must_use]
pub fn is_common(password: &[u8]) -> bool {
    let first = password.iter().position(u8::is_ascii_alphabetic);
    let last = password.iter().rposition(u8::is_ascii_alphabetic);
    let (Some(first), Some(last)) = (first, last) else {
        return true;
    };
    let after = last.saturating_add(1);
    let letters = password.get(first..after).unwrap_or_default();
    letters.len() < SHORTEST
        || repeats(letters)
        || COMMON.lines().any(|common| {
            let starts = after.saturating_sub(common.len())..=first;
            password
                .windows(common.len())
                .enumerate()
                .any(|(start, typed)| starts.contains(&start) && reads_as(typed, common))
        })
}

/// Whether `text` is one piece again and again, the last time perhaps cut short.
fn repeats(text: &[u8]) -> bool {
    (1..=text.len().div_ceil(2)).any(|piece| {
        let rest = text.iter().skip(piece);
        text.iter()
            .zip(rest)
            .all(|(one, again)| one.eq_ignore_ascii_case(again))
    })
}

/// Whether `typed` is the listed `common` with capitals, digits and signs.
fn reads_as(typed: &[u8], common: &str) -> bool {
    typed.iter().zip(common.bytes()).all(|(&typed, letter)| {
        plain(typed) == letter || (letter == b'l' && matches!(typed, b'1' | b'!'))
    })
}

/// A character in small letters, or the letter that a digit or sign resembles.
fn plain(typed: u8) -> u8 {
    match typed {
        b'0' => b'o',
        b'1' | b'!' => b'i',
        b'3' => b'e',
        b'4' | b'@' => b'a',
        b'5' | b'$' => b's',
        b'7' => b't',
        typed => typed.to_ascii_lowercase(),
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::string::String;
    use std::vec::Vec;

    use super::*;

    #[test]
    fn a_common_password_is_found_however_it_is_dressed() {
        for common in [
            "password",
            "Password1",
            "P4ssw0rd!",
            "2026pa$$word",
            "trustno1",
            "1qaz2wsx",
            "1q2w3e4r",
            "a1b2c3d4",
            "ILoveYou22",
            "!adk0s!2026",
            "$unshine1",
            "Dakot@2026",
            "7igger2026",
            "0range2026",
            "1nternet2026",
            "We1come2026",
            "12he!!o34",
            "1qaz@WSX",
            "aaaaaaaaaaaaaa",
            "passwordpassword1",
            "Marlin marlin",
            "abcdefghijklmnopqrstuvwxyz",
            "qwertyuiopasdfghjklzxcvbnm",
            "ab123456",
            "12345678",
            "",
        ] {
            assert!(is_common(common.as_bytes()), "{common}");
        }
        for other in [
            "pin4adkos",
            "kestrel42x",
            "k3x9mm2q",
            "passw1rd42",
            "marlin marten",
            "correct horse 9 battery",
            "abz",
        ] {
            assert!(!is_common(other.as_bytes()), "{other}");
        }
    }

    #[test]
    fn the_list_is_in_order_and_holds_only_plain_ones() {
        let listed: Vec<&str> = COMMON.lines().collect();
        assert!(listed.is_sorted_by(|one, next| one < next));
        assert!(cfg!(miri) || listed.len() > 8000);
        for common in listed {
            let found: Vec<u8> = common.bytes().map(plain).collect();
            assert_eq!(String::from_utf8(found).unwrap(), common);
            assert!(common.len() >= SHORTEST);
        }
    }
}
