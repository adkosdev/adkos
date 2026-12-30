//! Attack: `libs/hid/src/keys.rs::any_report_and_any_scancode_send_a_few_bytes`

//! What the keys of a keyboard send: a USB one tells of them by HID usage,
//! and a PS/2 one by scancodes that [`usage_of`] turns into usages.

use super::REPORT;

const SHIFTS: u8 = 0x22;
const CONTROLS: u8 = 0x11;
const C: u8 = 0x06;
/// What Ctrl+C sends, as a serial terminal sends it.
const STOP: &[u8] = b"\x03";

/// The keys that send text, in the US layout: the usage of the first of a
/// row, and what each sends without and with shift. The keypad always sends
/// its digits, and the key next to the left shift that European keyboards
/// add, 0x64, the signs that most of them print on it; 0x32 is the place of
/// 0x31 on those. The keys that only Japanese and Brazilian keyboards have
/// send a byte that is not ASCII, so that a line refuses them instead of
/// losing them with no word.
const ROWS: [(u8, &[u8], &[u8]); 8] = [
    (
        0x04,
        b"abcdefghijklmnopqrstuvwxyz",
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    ),
    (0x1e, b"1234567890\n", b"!@#$%^&*()\n"),
    (0x2a, b"\x08\t -=[]\\\\;'`,./", b"\x08\t _+{}||:\"~<>?"),
    (0x54, b"/*-+\n1234567890.<", b"/*-+\n1234567890.>"),
    (0x67, b"=", b"="),
    (0x85, b"\xff=", b"\xff="),
    (0x87, b"\xff", b"\xff"),
    (0x89, b"\xff", b"\xff"),
];

/// The keys that edit a line send a VT sequence, as a serial terminal sends
/// it: the arrows, home, end and delete.
const EDITING: [(u8, &[u8]); 7] = [
    (0x4a, b"\x1b[H"),
    (0x4c, b"\x1b[3~"),
    (0x4d, b"\x1b[F"),
    (0x4f, b"\x1b[C"),
    (0x50, b"\x1b[D"),
    (0x51, b"\x1b[B"),
    (0x52, b"\x1b[A"),
];

/// The usages of the scancodes of set 1, from the first of each row.
const SCANCODES: [(u8, &[u8]); 10] = [
    (
        0x02,
        &[
            0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x2d, 0x2e, 0x2a, 0x2b,
            0x14, 0x1a, 0x08, 0x15, 0x17, 0x1c, 0x18, 0x0c, 0x12, 0x13, 0x2f, 0x30, 0x28,
        ],
    ),
    (
        0x1e,
        &[
            0x04, 0x16, 0x07, 0x09, 0x0a, 0x0b, 0x0d, 0x0e, 0x0f, 0x33, 0x34, 0x35,
        ],
    ),
    (
        0x2b,
        &[
            0x31, 0x1d, 0x1b, 0x06, 0x19, 0x05, 0x11, 0x10, 0x36, 0x37, 0x38,
        ],
    ),
    (0x37, &[0x55]),
    (0x39, &[0x2c]),
    (
        0x47,
        &[
            0x5f, 0x60, 0x61, 0x56, 0x5c, 0x5d, 0x5e, 0x57, 0x59, 0x5a, 0x5b, 0x62, 0x63,
        ],
    ),
    (0x56, &[0x64]),
    (0x59, &[0x67]),
    (0x73, &[0x87]),
    (0x7d, &[0x89, 0x85]),
];

/// The usages of the scancodes that come after an 0xe0.
const EXTENDED: [(u8, u8); 9] = [
    (0x1c, 0x58),
    (0x35, 0x54),
    (0x47, 0x4a),
    (0x48, 0x52),
    (0x4b, 0x50),
    (0x4d, 0x4f),
    (0x4f, 0x4d),
    (0x50, 0x51),
    (0x53, 0x4c),
];

/// The usage of the key that a PS/2 keyboard tells of with `scancode` of
/// set 1, after an 0xe0 when `extended`, if it is one that sends something.
#[must_use]
pub fn usage_of(scancode: u8, extended: bool) -> Option<u8> {
    if extended {
        return value(&EXTENDED, scancode);
    }
    SCANCODES
        .iter()
        .find_map(|&(first, usages)| place(usages, first, scancode)?.first().copied())
}

/// What the key of `usage` sends, nothing if it is not one that does. With
/// Ctrl held, only C sends something, 3.
#[must_use]
pub fn sent(usage: u8, shifted: bool, controlled: bool) -> &'static [u8] {
    if controlled {
        return if usage == C { STOP } else { &[] };
    }
    ROWS.iter()
        .find_map(|&(first, plain, shift)| place(if shifted { shift } else { plain }, first, usage))
        .or_else(|| value(&EDITING, usage))
        .unwrap_or_default()
}

/// The entry of `row` for `code`, when `row` goes from the code `first`.
fn place(row: &'static [u8], first: u8, code: u8) -> Option<&'static [u8]> {
    let index = usize::from(code.checked_sub(first)?);
    row.get(index..=index)
}

fn value<T: Copy>(table: &[(u8, T)], code: u8) -> Option<T> {
    table
        .iter()
        .find(|entry| entry.0 == code)
        .map(|entry| entry.1)
}

/// Passes to `key` the bytes of the keys pressed in `report` and not in
/// `previous`.
pub fn pressed(previous: &[u8; REPORT], report: &[u8; REPORT], mut key: impl FnMut(u8)) {
    let shifted = report[0] & SHIFTS != 0;
    let controlled = report[0] & CONTROLS != 0;
    for &usage in &report[2..] {
        if !previous[2..].contains(&usage) {
            sent(usage, shifted, controlled)
                .iter()
                .copied()
                .for_each(&mut key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A keyboard says anything: each of its six keys sends one short sequence
    /// at most, and every scancode is a key or nothing.
    #[test]
    fn any_report_and_any_scancode_send_a_few_bytes() {
        for modifiers in [0, 0x02, 0x10, u8::MAX] {
            for usage in 0..=u8::MAX {
                let mut keys = 0;
                let report = [modifiers, 0, usage, usage, usage, usage, usage, usage];
                pressed(&[0; 8], &report, |_| keys += 1);
                assert!(keys <= 6 * 4, "{usage:#x}");
            }
        }
        for code in 0..=u8::MAX {
            for extended in [false, true] {
                let usage = usage_of(code, extended);
                assert!(usage.is_none_or(|usage| !sent(usage, false, false).is_empty()));
            }
        }
    }
}
