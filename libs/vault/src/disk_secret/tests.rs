extern crate std;

use std::vec::Vec;

use super::*;

fn code_text_shown(code: &[u8; CODE]) -> [u8; CODE_TEXT] {
    *code_text(code).expose()
}

/// What [`parse_code`] reads, to compare.
fn parsed(text: &[u8]) -> Option<[u8; CODE]> {
    parse_code(text).map(|code| *code.expose())
}

fn sample_code() -> [u8; CODE] {
    core::array::from_fn(|at| u8::try_from(at).unwrap().wrapping_mul(37))
}

#[test]
fn codes_show_checked_groups_and_parse_back() {
    let code = sample_code();
    let text = code_text_shown(&code);
    assert_eq!(text.len(), 79);
    let groups: Vec<&[u8]> = text.split(|&byte| byte == b'-').collect();
    assert_eq!(groups.len(), 8);
    assert!(groups.iter().all(|group| group.len() == 9));
    assert_eq!(&groups[0][..8], b"00254a6f");
    assert_eq!(parsed(&text), Some(code));
    assert_eq!(parsed(&text.to_ascii_uppercase()), Some(code));
    assert_eq!(parsed(&code_text_shown(&[0; CODE])), Some([0; CODE]));
    assert_eq!(parsed(&text[..78]), None);
    assert_eq!(parsed(&[&text[..], b"0"].concat()), None);
    let mut moved = text;
    moved.swap(8, 9);
    assert_eq!(parsed(&moved), None);
    let mut wrong = text;
    wrong[0] = b'g';
    assert_eq!(parsed(&wrong), None);
}

/// Miri, which is slow, tries one place in seven: among them are every group
/// and every place within a group.
#[test]
fn a_typo_in_any_group_is_caught() {
    let text = code_text_shown(&sample_code());
    let step = if cfg!(miri) { 7 } else { 1 };
    for at in (0..text.len()).step_by(step).filter(|&at| text[at] != b'-') {
        for digit in b"0123456789abcdef"
            .iter()
            .filter(|&&digit| digit != text[at])
        {
            let mut typo = text;
            typo[at] = *digit;
            assert_eq!(parsed(&typo), None, "{at} {digit}");
        }
        let next = at + 1;
        if next < text.len() && text[next] != b'-' && text[next] != text[at] {
            let mut swapped = text;
            swapped.swap(at, next);
            let pair = [text[at], text[next]];
            if pair != *b"0f" && pair != *b"f0" {
                assert_eq!(parsed(&swapped), None, "swap at {at}");
            }
        }
    }
}

#[test]
fn check_digits_have_known_values() {
    assert_eq!(&code_text_shown(&sample_code())[..9], b"00254a6f6");
    assert_eq!(&code_text_shown(&[0xff; CODE])[..9], b"ffffffff8");
}

#[test]
fn a_swap_of_two_neighbouring_digits_is_caught() {
    let text = code_text_shown(&sample_code());
    let mut swapped = text;
    swapped.swap(3, 4);
    assert_eq!(parsed(&swapped), None);
}

#[test]
fn a_password_needs_its_length_and_letters_and_a_digit_unless_it_is_long() {
    for strong in [&b"pin4adkos"[..], b"pin4adko", b"kestrel marlin"] {
        assert!(strong_pin(strong));
    }
    for weak in [
        &b"pin4adk"[..],
        b"12345678",
        b"onlywords",
        b"kestrelmarlin",
        b"12345678901234",
        b"",
        b"........",
    ] {
        assert!(!strong_pin(weak));
    }
    assert!(strong_pin("ñandú7ño".as_bytes()));
    for weak in ["ñandú7ñ", "kestrelmarliñ"] {
        assert!(!strong_pin(weak.as_bytes()));
    }
}

#[test]
fn a_code_opens_however_it_is_typed_and_a_password_only_as_it_is() {
    let shown = code_text(&sample_code());
    let text = std::str::from_utf8(shown.expose()).unwrap();
    let typed = as_shown(&text.to_uppercase());
    assert_eq!(typed.expose()[..], shown.expose()[..]);
    assert_eq!(as_shown("Pin4adkos").expose()[..], b"Pin4adkos"[..]);
}
