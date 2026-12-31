//! Attack: `libs/hid/src/keys.rs::any_report_and_any_scancode_send_a_few_bytes`

//! What the keys of a keyboard send: a USB one tells of them by HID usage,
//! and a PS/2 one by scancodes that [`usage_of`] turns into usages.

use super::{Layout, REPORT};

const SHIFTS: u8 = 0x22;
const CONTROLS: u8 = 0x11;
const RIGHT_ALT: u8 = 0x40;
const C: u8 = 0x06;
/// What Ctrl+C sends, as a serial terminal sends it.
pub(crate) const STOP: &[u8] = b"\x03";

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

/// The scancodes of what can be held, a release's bit, and the prefix of the
/// keys that older keyboards lacked.
const LEFT_SHIFT: u8 = 0x2a;
const RIGHT_SHIFT: u8 = 0x36;
const CONTROL: u8 = 0x1d;
const ALT: u8 = 0x38;
const RELEASED: u8 = 1 << 7;
const EXTENDED_NEXT: u8 = 0xe0;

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

/// What is held while a key goes down.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Held {
    pub shift: bool,
    pub control: bool,
    pub right_alt: bool,
}

/// A key that goes down, by its HID usage, and what is held then.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Press {
    pub usage: u8,
    pub held: Held,
}

impl Press {
    /// What it sends, nothing if it is not a key that does. A sign that
    /// `layout` has with the right alt goes first, since some keyboards send
    /// that key as Ctrl with it; with Ctrl held, only C sends something else,
    /// 3.
    #[must_use]
    pub fn sent(self, layout: Layout) -> &'static [u8] {
        let Self { usage, held } = self;
        let signs = value(layout.signs(), usage);
        let [plain, shift, right_alt] = signs.unwrap_or_default().map(str::as_bytes);
        if held.right_alt && !right_alt.is_empty() {
            return right_alt;
        }
        if held.control {
            return if usage == C { STOP } else { &[] };
        }
        if signs.is_some() {
            return if held.shift { shift } else { plain };
        }
        ROWS.iter()
            .find_map(|&(first, plain, shift)| {
                place(if held.shift { shift } else { plain }, first, usage)
            })
            .or_else(|| value(&EDITING, usage))
            .unwrap_or_default()
    }
}

/// What is typed: a byte that a serial line brings, or a key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Typed {
    Byte(u8),
    Press(Press),
}

/// The state of a PS/2 keyboard between its scancodes of set 1: what is held,
/// and a prefix that waits for its code.
#[derive(Debug, Clone, Copy, Default)]
pub struct Scancodes {
    shift: bool,
    controls: [bool; 2],
    right_alt: bool,
    extended: bool,
}

impl Scancodes {
    /// The key that goes down with `scancode`, if it is one that sends
    /// something.
    pub fn press(&mut self, scancode: u8) -> Option<Press> {
        if scancode == EXTENDED_NEXT {
            self.extended = true;
            return None;
        }
        let extended = core::mem::take(&mut self.extended);
        let down = scancode & RELEASED == 0;
        let [left, right] = &mut self.controls;
        match (scancode & !RELEASED, extended) {
            (LEFT_SHIFT | RIGHT_SHIFT, false) => self.shift = down,
            (CONTROL, false) => *left = down,
            (CONTROL, true) => *right = down,
            (ALT, true) => self.right_alt = down,
            (code, _) if down => {
                let held = Held {
                    shift: self.shift,
                    control: self.controls != [false; 2],
                    right_alt: self.right_alt,
                };
                return usage_of(code, extended).map(|usage| Press { usage, held });
            }
            _ => {}
        }
        None
    }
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

/// Whether the key of `usage` sends something with nothing held, which is the
/// same in every layout.
fn writes(usage: u8) -> bool {
    let held = Held::default();
    !Press { usage, held }.sent(Layout::default()).is_empty()
}

/// Passes to `press` the keys that are down in `report` and not in `previous`,
/// of those that send something with nothing held.
pub fn pressed(previous: &[u8; REPORT], report: &[u8; REPORT], mut press: impl FnMut(Press)) {
    let held = Held {
        shift: report[0] & SHIFTS != 0,
        control: report[0] & CONTROLS != 0,
        right_alt: report[0] & RIGHT_ALT != 0,
    };
    for &usage in &report[2..] {
        if !previous[2..].contains(&usage) && writes(usage) {
            press(Press { usage, held });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A driver tells only of the keys that write in the US layout.
    #[test]
    fn a_layout_adds_no_key() {
        for layout in Layout::ALL {
            assert!(layout.signs().iter().all(|&(usage, _)| writes(usage)));
        }
    }

    /// A keyboard says anything: each key sends one short sequence
    /// at most, and every scancode is a key or nothing.
    #[test]
    fn any_report_and_any_scancode_send_a_few_bytes() {
        for modifiers in [0, 0x02] {
            for usage in 0..=u8::MAX {
                let report = [modifiers, 0, usage, 0, 0, 0, 0, 0];
                pressed(&[0; 8], &report, |press| {
                    assert!(press.sent(Layout::default()).len() <= 4, "{usage:#x}");
                });
            }
        }
        for code in 0..=u8::MAX {
            for extended in [false, true] {
                let usage = usage_of(code, extended);
                assert!(usage.is_none_or(writes));
            }
        }
    }
}
