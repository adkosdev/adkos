//! The layouts of a keyboard: what each writes on its keys, and the accents
//! that wait for their letter.
//!
//! Attack: `libs/hid/src/layout.rs::every_layout_writes_all_of_ascii`

use super::{Press, keys::STOP};

/// What a key writes with nothing held, with shift, and with the right alt,
/// which is empty when it adds no sign.
type Signs = [&'static str; 3];

/// The keys of a Spanish keyboard that write something else than a US one.
const SPANISH: [(u8, Signs); 23] = [
    (0x08, ["e", "E", "€"]),
    (0x1e, ["1", "!", "|"]),
    (0x1f, ["2", "\"", "@"]),
    (0x20, ["3", "·", "#"]),
    (0x21, ["4", "$", "~"]),
    (0x22, ["5", "%", "€"]),
    (0x23, ["6", "&", "¬"]),
    (0x24, ["7", "/", ""]),
    (0x25, ["8", "(", ""]),
    (0x26, ["9", ")", ""]),
    (0x27, ["0", "=", ""]),
    (0x2d, ["'", "?", ""]),
    (0x2e, ["¡", "¿", ""]),
    (0x2f, ["`", "^", "["]),
    (0x30, ["+", "*", "]"]),
    (0x31, ["ç", "Ç", "}"]),
    (0x32, ["ç", "Ç", "}"]),
    (0x33, ["ñ", "Ñ", ""]),
    (0x34, ["´", "¨", "{"]),
    (0x35, ["º", "ª", "\\"]),
    (0x36, [",", ";", ""]),
    (0x37, [".", ":", ""]),
    (0x38, ["-", "_", ""]),
];

/// An accent, the letters it goes on, and those letters with it, of two bytes
/// each.
#[derive(Debug)]
struct Accent {
    sign: &'static str,
    letters: &'static str,
    accented: &'static str,
}

const ACCENTS: [Accent; 4] = [
    Accent {
        sign: "´",
        letters: "aeiouyAEIOUY",
        accented: "áéíóúýÁÉÍÓÚÝ",
    },
    Accent {
        sign: "`",
        letters: "aeiouAEIOU",
        accented: "àèìòùÀÈÌÒÙ",
    },
    Accent {
        sign: "^",
        letters: "aeiouAEIOU",
        accented: "âêîôûÂÊÎÔÛ",
    },
    Accent {
        sign: "¨",
        letters: "aeiouyAEIOU",
        accented: "äëïöüÿÄËÏÖÜ",
    },
];

impl Accent {
    /// The letter `text` with this accent, or the accent alone for a space.
    fn on(&self, text: &[u8]) -> Option<&'static [u8]> {
        if text == b" " {
            return Some(self.sign.as_bytes());
        }
        let &[letter] = text else {
            return None;
        };
        let place = self.letters.bytes().position(|other| other == letter)?;
        let (letters, _) = self.accented.as_bytes().as_chunks::<2>();
        letters.get(place).map(<[u8; 2]>::as_slice)
    }
}

/// What the keys of a keyboard write.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Layout {
    #[default]
    UnitedStates,
    Spanish,
}

impl Layout {
    pub const ALL: [Self; 2] = [Self::UnitedStates, Self::Spanish];

    /// Its name on a line of the shell.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::UnitedStates => "us",
            Self::Spanish => "es",
        }
    }

    /// Its number in the header of a disk and in the `account` protocol, which
    /// never changes; 0 is no layout.
    #[must_use]
    pub const fn number(self) -> u16 {
        match self {
            Self::UnitedStates => 1,
            Self::Spanish => 2,
        }
    }

    #[must_use]
    pub fn numbered(number: u16) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|layout| layout.number() == number)
    }

    #[must_use]
    pub fn named(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|layout| layout.name() == name)
    }

    /// The one after it, and the first after the last.
    #[must_use]
    pub const fn next(self) -> Self {
        match self {
            Self::UnitedStates => Self::Spanish,
            Self::Spanish => Self::UnitedStates,
        }
    }

    /// Its keys that write something else than those of a US keyboard.
    pub(crate) const fn signs(self) -> &'static [(u8, Signs)] {
        match self {
            Self::UnitedStates => &[],
            Self::Spanish => &SPANISH,
        }
    }

    /// The accent that `text` is, when it waits for its letter in this
    /// layout.
    fn accent(self, text: &[u8]) -> Option<&'static Accent> {
        match self {
            Self::UnitedStates => None,
            Self::Spanish => ACCENTS.iter().find(|accent| accent.sign.as_bytes() == text),
        }
    }
}

/// The most bytes that a key writes: an accent before a key that edits.
pub const MOST_WRITTEN: usize = 6;

/// Writes the keys of a keyboard in a layout. An accent waits for the next
/// key that writes, and goes before what it writes when they make no letter
/// together. Ctrl+C forgets it.
#[derive(Debug, Default)]
pub struct Writer {
    layout: Layout,
    accent: Option<&'static Accent>,
}

impl Writer {
    #[must_use]
    pub const fn new(layout: Layout) -> Self {
        Self {
            layout,
            accent: None,
        }
    }

    #[must_use]
    pub const fn layout(&self) -> Layout {
        self.layout
    }

    /// What `press` writes, in two parts.
    pub fn write(&mut self, press: Press) -> [&'static [u8]; 2] {
        let text = press.sent(self.layout);
        if text.is_empty() {
            return [&[], &[]];
        }
        if text == STOP {
            self.forget();
        }
        let Some(accent) = self.accent.take() else {
            self.accent = self.layout.accent(text);
            return [&[], if self.accent.is_some() { &[] } else { text }];
        };
        accent
            .on(text)
            .map_or([accent.sign.as_bytes(), text], |letter| [&[], letter])
    }

    /// Forgets an accent that waits for its letter.
    pub const fn forget(&mut self) {
        self.accent = None;
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::string::String;
    use std::vec::Vec;

    use super::*;
    use crate::Held;

    const PLAIN: Held = Held {
        shift: false,
        control: false,
        right_alt: false,
    };
    const SHIFT: Held = Held {
        shift: true,
        ..PLAIN
    };
    const RIGHT_ALT: Held = Held {
        right_alt: true,
        ..PLAIN
    };
    const SPACE: (u8, Held) = (0x2c, PLAIN);
    const ACUTE: (u8, Held) = (0x34, PLAIN);
    const E: (u8, Held) = (0x08, PLAIN);

    fn written(layout: Layout, keys: &[(u8, Held)]) -> String {
        let mut writer = Writer::new(layout);
        let bytes: Vec<u8> = keys
            .iter()
            .flat_map(|&(usage, held)| writer.write(Press { usage, held }).concat())
            .collect();
        String::from_utf8(bytes).unwrap()
    }

    #[test]
    fn each_layout_has_a_number_for_good() {
        assert_eq!(Layout::ALL.map(Layout::number), [1, 2]);
        for layout in Layout::ALL {
            assert_eq!(Layout::numbered(layout.number()), Some(layout));
        }
        for unknown in [0, 3, u16::MAX] {
            assert_eq!(Layout::numbered(unknown), None);
        }
    }

    /// A password is ASCII, so each layout can type any of them.
    #[test]
    fn every_layout_writes_all_of_ascii() {
        for layout in Layout::ALL {
            let mut signs = String::new();
            for usage in (0x04..=0x38).chain([0x64]) {
                for held in [PLAIN, SHIFT, RIGHT_ALT] {
                    signs += &written(layout, &[(usage, held), SPACE]);
                }
            }
            for sign in ' '..='~' {
                assert!(signs.contains(sign), "{sign} in {layout:?}");
            }
        }
    }

    #[test]
    fn a_spanish_keyboard_writes_what_is_printed_on_it() {
        let row = |usages: &[u8], held| -> String {
            usages
                .iter()
                .map(|&usage| written(Layout::Spanish, &[(usage, held)]))
                .collect()
        };
        let signs: Vec<u8> = (0x1e..=0x27)
            .chain([0x2d, 0x2e, 0x30, 0x31, 0x32, 0x33])
            .chain(0x35..=0x38)
            .chain([0x64])
            .collect();
        assert_eq!(row(&signs, PLAIN), "1234567890'¡+ççñº,.-<");
        assert_eq!(row(&signs, SHIFT), "!\"·$%&/()=?¿*ÇÇÑª;:_>");
        let third = [
            0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23, 0x08, 0x2f, 0x30, 0x31, 0x34, 0x35,
        ];
        assert_eq!(row(&third, RIGHT_ALT), "|@#~€¬€[]}{\\");
        assert_eq!(row(&[0x04, 0x33], RIGHT_ALT), "añ");
    }

    /// Some keyboards send the right alt as Ctrl with it.
    #[test]
    fn the_right_alt_wins_over_ctrl_only_where_it_has_a_sign() {
        let both = Held {
            control: true,
            ..RIGHT_ALT
        };
        assert_eq!(written(Layout::Spanish, &[(0x1f, both)]), "@");
        assert_eq!(written(Layout::Spanish, &[(0x06, both)]), "\x03");
        assert_eq!(written(Layout::Spanish, &[(0x33, both)]), "");
        assert_eq!(written(Layout::UnitedStates, &[(0x1f, both)]), "");
    }

    /// A keyboard says anything, and an accent may wait before it.
    #[test]
    fn any_press_writes_a_few_bytes() {
        let step = if cfg!(miri) { 7 } else { 1 };
        for layout in Layout::ALL {
            for usage in (0..=u8::MAX).step_by(step) {
                for bits in 0..8 {
                    let held = Held {
                        shift: bits & 1 != 0,
                        control: bits & 2 != 0,
                        right_alt: bits & 4 != 0,
                    };
                    let mut writer = Writer::new(layout);
                    writer.write(Press {
                        usage: ACUTE.0,
                        held: PLAIN,
                    });
                    let text = writer.write(Press { usage, held }).concat();
                    assert!(text.len() <= MOST_WRITTEN, "{usage:#x} {held:?}");
                }
            }
        }
    }

    #[test]
    fn an_accent_goes_on_the_next_letter() {
        let accents = [(0x34, PLAIN), (0x2f, PLAIN), (0x2f, SHIFT), (0x34, SHIFT)];
        for (accent, letters) in accents.into_iter().zip(["éÉ", "èÈ", "êÊ", "ëË"]) {
            let typed = [accent, E, accent, (0x08, SHIFT)];
            assert_eq!(written(Layout::Spanish, &typed), letters);
        }
    }

    #[test]
    fn each_letter_with_an_accent_is_that_letter() {
        let bases = [
            ('a', "áàâä"),
            ('e', "éèêë"),
            ('i', "íìîï"),
            ('o', "óòôö"),
            ('u', "úùûü"),
            ('y', "ý  ÿ"),
        ];
        for (nth, accent) in ACCENTS.iter().enumerate() {
            for (letter, with_accents) in bases {
                let expected = with_accents.chars().nth(nth).unwrap();
                let upper = expected.to_uppercase().next().unwrap();
                for (letter, expected) in [(letter, expected), (letter.to_ascii_uppercase(), upper)]
                {
                    let latin = expected != ' ' && u8::try_from(expected).is_ok();
                    let found = accent.on(&[u8::try_from(letter).unwrap()]);
                    let found = found.map(|bytes| str::from_utf8(bytes).unwrap());
                    let expected = latin.then(|| String::from(expected));
                    assert_eq!(found, expected.as_deref(), "{letter} {}", accent.sign);
                }
            }
        }
    }

    #[test]
    fn an_accent_with_no_letter_for_it_is_written() {
        let typed = |keys: &[_]| written(Layout::Spanish, keys);
        assert_eq!(typed(&[ACUTE]), "");
        assert_eq!(typed(&[ACUTE, SPACE, SPACE]), "´ ");
        assert_eq!(typed(&[ACUTE, (0x16, PLAIN)]), "´s");
        assert_eq!(typed(&[ACUTE, (0x33, PLAIN)]), "´ñ");
        assert_eq!(typed(&[ACUTE, ACUTE, E]), "´´e");
        assert_eq!(typed(&[ACUTE, (0x50, PLAIN)]), "´\x1b[D");
        assert_eq!(written(Layout::UnitedStates, &[(0x35, PLAIN), E]), "`e");
    }

    #[test]
    fn a_key_that_writes_nothing_leaves_an_accent_waiting() {
        let control = Held {
            control: true,
            ..PLAIN
        };
        let typed = |keys: &[_]| written(Layout::Spanish, keys);
        assert_eq!(typed(&[ACUTE, (0x04, control), E]), "é");
        assert_eq!(typed(&[ACUTE, (0x06, control), E]), "\x03e");
    }

    #[test]
    fn a_forgotten_accent_is_not_written() {
        let mut writer = Writer::new(Layout::Spanish);
        let press = |(usage, held)| Press { usage, held };
        writer.write(press(ACUTE));
        writer.forget();
        assert_eq!(writer.write(press(E)), [b"".as_slice(), b"e"]);
    }

    #[test]
    fn a_layout_is_found_by_its_name() {
        for layout in Layout::ALL {
            assert_eq!(Layout::named(layout.name()), Some(layout));
        }
        assert_eq!(Layout::named("fr"), None);
    }

    #[test]
    fn every_layout_comes_after_another() {
        let mut layout = Layout::default();
        for expected in Layout::ALL.into_iter().skip(1).chain([Layout::default()]) {
            layout = layout.next();
            assert_eq!(layout, expected);
        }
    }
}
