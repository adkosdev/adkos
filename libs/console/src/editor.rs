//! A line editor: the keys of a terminal turned into a line of text and the
//! echo that shows it, with a history of past lines.
//!
//! Keys arrive as bytes, as a serial terminal sends them: the UTF-8 of the
//! characters that are [`typable`], each a cell wide, `\n` or `\r` for enter, 8 or 127 for backspace, and the VT sequences of
//! the arrows (`ESC [ A` to `ESC [ D`), home (`ESC [ H`), end (`ESC [ F`) and
//! delete (`ESC [ 3 ~`); `ESC O` starts the same sequences. Other keys and
//! sequences, `ESC [ 1 ; 5 C` among them, are ignored whole. Text that the
//! line cannot take is told by [`Editor::missed`], since what is left of the
//! line may ask for something else. The echo uses only the sequences that
//! [`Grid`](crate::Grid) reads.
//!
//! Attack: pending COB-3, logic moved to libraries with host tests, fuzz and
//! mutants

use zeroize::Zeroize;

use crate::typable;

/// The longest line an [`Editor`] holds, in bytes; one with more is [`Missed::End`].
/// The 24 words of a recovery key take at most 215.
pub const MAX_LINE: usize = 256;
/// How many past lines an [`Editor`] remembers.
pub const HISTORY: usize = 32;

const BACKSPACE: u8 = 0x08;
const DELETE: u8 = 0x7f;
const ESCAPE: u8 = 0x1b;
/// The number of a sequence with more than one digit or parameter, which no
/// key the editor reads sends.
const OTHER: u8 = 0xff;
const BLANKS: [u8; MAX_LINE] = [b' '; MAX_LINE];

/// What was typed on a line and is not in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Missed {
    /// A tab, a character that is not [`typable`], or one typed after Escape,
    /// which a terminal also sends for one typed with Alt.
    Character,
    /// What did not fit in [`MAX_LINE`].
    End,
    /// All of it, typed while a program ran after the most keys that
    /// [`Ahead`](crate::Ahead) keeps.
    Ahead,
    /// None of it, but it is a secret with a character that is not ASCII,
    /// which not every keyboard has.
    Secret,
}

/// Where the editor is inside a VT sequence: `Sequence` carries its one
/// digit, 0 for none or [`OTHER`]. `Letter` carries how many bytes were read
/// of a character with several.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Keys {
    Text,
    Escape,
    Sequence(u8),
    Letter(usize),
}

/// A line of at most [`MAX_LINE`] bytes of UTF-8. Every byte past `len` is zero, so
/// that copying or wiping a line never keeps text that was deleted.
#[derive(Clone, Copy)]
struct Line {
    bytes: [u8; MAX_LINE],
    len: usize,
}

impl Line {
    const EMPTY: Self = Self {
        bytes: [0; MAX_LINE],
        len: 0,
    };

    #[expect(
        clippy::indexing_slicing,
        reason = "len is at most MAX_LINE: insert refuses what does not fit"
    )]
    fn text(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    /// The cells that the first `end` bytes take: one for each character.
    fn cells(&self, end: usize) -> usize {
        let text = self.text().iter().take(end);
        text.filter(|&&byte| !continues(byte)).count()
    }

    /// Where the character before `at` starts, or `at` at the start.
    fn before(&self, at: usize) -> usize {
        let text = self.text().get(..at).unwrap_or_default();
        text.iter()
            .rposition(|&byte| !continues(byte))
            .unwrap_or(at)
    }

    /// Where the character at `at` ends, or `at` at the end.
    fn after(&self, at: usize) -> usize {
        let rest = self.text().iter().skip(at);
        let end = |rest: usize| at.saturating_add(rest).saturating_add(1);
        let next = rest.skip(1).position(|&byte| !continues(byte));
        next.map_or(self.len, end)
    }

    /// Inserts `letter` at `at`; refuses when it does not fit.
    fn insert(&mut self, at: usize, letter: &str) -> bool {
        let end = self.len.saturating_add(letter.len());
        let Some(moved) = self.bytes.get_mut(at..end) else {
            return false;
        };
        moved.rotate_right(letter.len());
        for (slot, byte) in moved.iter_mut().zip(letter.bytes()) {
            *slot = byte;
        }
        self.len = end;
        true
    }

    /// Removes the character at `at`, leaving zeros where the last bytes were;
    /// refuses when there is none.
    fn remove(&mut self, at: usize) -> bool {
        let width = self.after(at).saturating_sub(at);
        let Some(rest @ [_, ..]) = self.bytes.get_mut(at..self.len) else {
            return false;
        };
        rest.rotate_left(width);
        rest.iter_mut().rev().take(width).for_each(|byte| *byte = 0);
        self.len = self.len.saturating_sub(width);
        true
    }
}

/// Whether `byte` goes on with a character of UTF-8.
const fn continues(byte: u8) -> bool {
    matches!(byte, 0x80..=0xbf)
}

/// The lines typed before, newest first.
struct History {
    lines: [Line; HISTORY],
    kept: usize,
}

impl History {
    /// The line typed `back` lines ago: the empty line for 0, none past the
    /// oldest kept.
    fn get(&self, back: usize) -> Option<&Line> {
        match back.checked_sub(1) {
            None => Some(&Line::EMPTY),
            Some(index) => self.lines.iter().take(self.kept).nth(index),
        }
    }

    fn push(&mut self, line: &Line) {
        let repeated = self.get(1).is_some_and(|last| last.text() == line.text());
        if line.len == 0 || repeated {
            return;
        }
        self.lines.rotate_right(1);
        self.lines[0] = *line;
        self.kept = self.kept.saturating_add(1).min(HISTORY);
    }
}

/// A line being typed, with the cursor inside it.
#[expect(
    missing_debug_implementations,
    reason = "it holds typed passwords, which are never printed"
)]
pub struct Editor {
    line: Line,
    cursor: usize,
    /// The cell of the cursor and the cells of the line, as echoed.
    echoed: (usize, usize),
    keys: Keys,
    /// The bytes of a character read so far, wiped once it is whole or the line
    /// ends.
    letter: [u8; 4],
    history: History,
    back: usize,
    changed: Option<usize>,
    missed: Option<Missed>,
}

/// Wipes the line being typed and every past line, which may hold a secret.
impl Drop for Editor {
    fn drop(&mut self) {
        self.line.bytes.zeroize();
        for line in &mut self.history.lines {
            line.bytes.zeroize();
        }
    }
}

impl Default for Editor {
    fn default() -> Self {
        Self::new()
    }
}

impl Editor {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            line: Line::EMPTY,
            cursor: 0,
            echoed: (0, 0),
            keys: Keys::Text,
            letter: [0; 4],
            history: History {
                lines: [Line::EMPTY; HISTORY],
                kept: 0,
            },
            back: 0,
            changed: None,
            missed: None,
        }
    }

    /// The line typed so far.
    #[must_use]
    pub fn line(&self) -> &[u8] {
        self.line.text()
    }

    /// What was typed first of what the line does not have, up to its end or
    /// to a past line taken in its place. Deleting what the line does have
    /// does not bring it back.
    #[must_use]
    pub const fn missed(&self) -> Option<Missed> {
        self.missed
    }

    /// Every byte the editor holds: the line being typed, each past line, in
    /// full, and the character read so far.
    #[cfg(test)]
    pub(crate) fn held(&self) -> impl Iterator<Item = &[u8]> {
        core::iter::once(&self.line)
            .chain(&self.history.lines)
            .map(|line| &line.bytes[..])
            .chain([&self.letter[..]])
    }

    /// Reads one key and passes to `echo` the bytes that show its effect at
    /// the cursor. Returns `true` when the key is enter: the line is done,
    /// the echo has moved past its end, and [`finish`](Self::finish) starts
    /// the next one.
    pub fn key(&mut self, key: u8, echo: &mut impl FnMut(&[u8])) -> bool {
        let (cursor, (cell, len)) = (self.cursor, self.echoed);
        let mut keys = core::mem::replace(&mut self.keys, Keys::Text);
        if matches!(keys, Keys::Letter(..)) && !continues(key) {
            self.miss(Missed::Character);
            self.letter.zeroize();
            keys = Keys::Text;
        }
        match (keys, key) {
            (_, b'\n' | b'\r') => {
                move_cursor(echo, len.saturating_sub(cell), b'C');
                echo(b"\n");
                return true;
            }
            (Keys::Text | Keys::Escape, ESCAPE) => self.keys = Keys::Escape,
            (Keys::Escape, b'[' | b'O') => self.keys = Keys::Sequence(0),
            (Keys::Sequence(0), b'0'..=b'9') => self.keys = Keys::Sequence(key),
            (Keys::Sequence(_), b' '..=b'?') => self.keys = Keys::Sequence(OTHER),
            (Keys::Sequence(number), b'@'..=b'~') => self.sequence(number, key),
            (Keys::Text, BACKSPACE | DELETE) => {
                if self.cursor > 0 {
                    self.cursor = self.line.before(self.cursor);
                    self.remove();
                }
            }
            (Keys::Text, b' '..=b'~' | 0x80..) => self.read(0, key),
            (Keys::Letter(held), _) => self.read(held, key),
            (_, b'\t' | 0x80..) | (Keys::Escape, b' '..=b'~') => self.miss(Missed::Character),
            _ => {}
        }
        if let Some(from) = self.changed.take() {
            self.redraw(from, echo);
        } else if self.cursor != cursor {
            let now = self.line.cells(self.cursor);
            move_cursor(echo, now.saturating_sub(cell), b'C');
            move_cursor(echo, cell.saturating_sub(now), b'D');
            self.echoed.0 = now;
        }
        false
    }

    /// Ends the line: keeps it in the history when `remember` is set, and
    /// starts an empty one, its bytes wiped.
    pub fn finish(&mut self, remember: bool) {
        if remember {
            self.history.push(&self.line);
        }
        self.line.bytes.zeroize();
        self.line.len = 0;
        self.letter.zeroize();
        (self.cursor, self.back, self.keys) = (0, 0, Keys::Text);
        self.echoed = (0, 0);
        self.missed = None;
    }

    fn sequence(&mut self, number: u8, key: u8) {
        match (number, key) {
            (0, b'A') => self.recall(self.back.saturating_add(1)),
            (0, b'B') => {
                if let Some(newer) = self.back.checked_sub(1) {
                    self.recall(newer);
                }
            }
            (0, b'C') => self.cursor = self.line.after(self.cursor),
            (0, b'D') => self.cursor = self.line.before(self.cursor),
            (0, b'H') | (b'1', b'~') => self.cursor = 0,
            (0, b'F') | (b'4', b'~') => self.cursor = self.line.len,
            (b'3', b'~') => self.remove(),
            _ => {}
        }
    }

    /// Reads `key` as the byte of a character after its first `held` ones,
    /// and inserts the character once it is whole.
    fn read(&mut self, held: usize, key: u8) {
        if let Some(slot) = self.letter.get_mut(held) {
            *slot = key;
        }
        let held = held.saturating_add(1);
        let read = core::str::from_utf8(self.letter.get(..held).unwrap_or_default());
        if read.is_err_and(|cut| cut.error_len().is_none()) {
            self.keys = Keys::Letter(held);
            return;
        }
        let letter = read.ok().and_then(|read| read.chars().next());
        match letter.filter(|&letter| typable(letter)) {
            Some(letter) => self.insert(letter),
            None => self.miss(Missed::Character),
        }
        self.letter.zeroize();
    }

    fn insert(&mut self, letter: char) {
        let mut bytes = [0; 4];
        if self
            .line
            .insert(self.cursor, letter.encode_utf8(&mut bytes))
        {
            self.mark(self.cursor);
            self.cursor = self.cursor.saturating_add(letter.len_utf8());
        } else {
            self.miss(Missed::End);
        }
    }

    fn miss(&mut self, missed: Missed) {
        self.missed = self.missed.or(Some(missed));
    }

    /// Removes the character at the cursor, if there is one.
    fn remove(&mut self) {
        if self.line.remove(self.cursor) {
            self.mark(self.cursor);
        }
    }

    /// Replaces the line with the one typed `back` lines ago; 0 is an empty
    /// line.
    fn recall(&mut self, back: usize) {
        let Some(&line) = self.history.get(back) else {
            return;
        };
        (self.line, self.cursor, self.back) = (line, line.len, back);
        self.missed = None;
        self.mark(0);
    }

    /// Notes that the text changed from `index` on.
    fn mark(&mut self, index: usize) {
        self.changed = Some(self.changed.map_or(index, |changed| changed.min(index)));
    }

    /// Redraws the line from the byte `from`, where the text changed: blanks what the old line
    /// had past the new end and leaves the cursor at its new place.
    #[expect(
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        reason = "the text changes at or before the old cursor and the new end, the old line is at most MAX_LINE long, and the new cursor is inside the new line"
    )]
    fn redraw(&mut self, from: usize, echo: &mut impl FnMut(&[u8])) {
        let (old, len) = self.echoed;
        let (cell, now) = (self.line.cells(self.cursor), self.line.cells(MAX_LINE));
        move_cursor(echo, old - self.line.cells(from), b'D');
        echo(&self.line.text()[from..]);
        let blank = len.saturating_sub(now);
        echo(&BLANKS[..blank]);
        move_cursor(echo, now + blank - cell, b'D');
        self.echoed = (cell, now);
    }
}

/// Passes to `echo` the sequence that moves the cursor `cells` cells in
/// `direction` (`C` right, `D` left), or nothing for none.
#[expect(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "a usize has at most 20 decimal digits, each below 10"
)]
fn move_cursor(echo: &mut impl FnMut(&[u8]), cells: usize, direction: u8) {
    if cells == 0 {
        return;
    }
    let mut digits = [0; 20];
    let mut start = digits.len();
    let mut rest = cells;
    while rest > 0 {
        start -= 1;
        digits[start] = b"0123456789"[rest % 10];
        rest /= 10;
    }
    echo(&[ESCAPE, b'[']);
    echo(&digits[start..]);
    echo(&[direction]);
}
