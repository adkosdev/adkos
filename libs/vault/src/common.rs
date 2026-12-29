//! Passwords that people use often, which someone who can try them offline
//! tries first. `common_passwords.txt` has the first 10,000 of the list that
//! `zxcvbn` 3.1.0 carries (MIT, `LICENSES/MIT-zxcvbn.txt`) and `adkos`, each as
//! [`plain`] leaves it, in order and without those under [`SHORTEST`].
//!
//! Attack: `mutants libs/vault/src/*.rs`

const COMMON: &str = include_str!("common_passwords.txt");
/// With fewer characters than these from its first letter to its last, a
/// password is little more than digits.
const SHORTEST: usize = 3;

/// Whether `password` is a common one, or one with other capitals, with digits
/// and signs around it or with them in the place of the letters they resemble.
/// So is one with under [`SHORTEST`] characters from its first letter to its
/// last.
#[must_use]
pub fn is_common(password: &[u8]) -> bool {
    plain(password).count() < SHORTEST
        || COMMON
            .lines()
            .any(|common| common.bytes().eq(plain(password)))
}

/// What is left of `password` from its first letter to its last, in small
/// letters and with the letter that each digit or sign resembles. It is never
/// written to memory.
fn plain(password: &[u8]) -> impl Iterator<Item = u8> {
    let first = password.iter().position(u8::is_ascii_alphabetic);
    let last = password.iter().rposition(u8::is_ascii_alphabetic);
    let inside = first
        .zip(last)
        .and_then(|(first, last)| password.get(first..=last));
    inside.unwrap_or_default().iter().map(|byte| match byte {
        b'0' => b'o',
        b'1' | b'!' => b'i',
        b'3' => b'e',
        b'4' | b'@' => b'a',
        b'5' | b'$' => b's',
        b'7' => b't',
        byte => byte.to_ascii_lowercase(),
    })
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
        assert!(listed.len() > 8000);
        for common in listed {
            let found: Vec<u8> = plain(common.as_bytes()).collect();
            assert_eq!(String::from_utf8(found).unwrap(), common);
            assert!(common.len() >= SHORTEST);
        }
    }
}
