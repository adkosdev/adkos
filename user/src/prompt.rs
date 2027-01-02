//! What the shell asks the person at the console: lines, secrets, and whether
//! to go on with a step that removes or replaces something.
//!
//! Attack: `mutants user/src/prompt.rs`

use alloc::vec::Vec;
use core::fmt::{self, Write};

use adkos_console::{Editor, MAX_LINE, Missed, printable};
use adkos_crypto::Secret;
use adkos_hid::Layout;
use adkos_shell::Escaped;
use adkos_shell::danger::{self, Care, Go, Level};
use zeroize::Zeroize;

use crate::Error;

/// The console, with the person who types at it.
pub trait Console: Write {
    /// Drops the keys already typed, so that a question is answered only by
    /// what is typed after it.
    fn drop_pending(&mut self) -> Result<(), Error>;
    /// The line the person types next, trimmed, echoed when `shown`. One
    /// that lost something is asked for again, once the keys typed after it
    /// are dropped.
    fn ask<'l>(&mut self, line: &'l mut [u8; MAX_LINE], shown: bool)
    -> Result<&'l str, fmt::Error>;
    /// The layout the keys are read in.
    fn layout(&self) -> Layout;
    /// Reads the keys as a keyboard with `layout` prints them from now on.
    fn set_layout(&mut self, layout: Layout);
}

/// The most bytes of one line the console prints.
pub const MAX_PRINTED: usize = 2 * MAX_LINE;

/// The line the console is printing, held until it ends. It may hold a
/// recovery key, a code or an item's text, so it is wiped then.
#[expect(
    missing_debug_implementations,
    reason = "it may hold a secret, which is never printed"
)]
pub struct Printed {
    line: Secret<[u8; MAX_PRINTED]>,
    len: usize,
    cut: bool,
}

impl Default for Printed {
    fn default() -> Self {
        Self {
            line: Secret::unfilled(),
            len: 0,
            cut: false,
        }
    }
}

impl Printed {
    /// Adds `text` and passes each line it ends to `print`. Any control
    /// character other than the line's end, which could move the cursor or
    /// clear the screen, is kept as `?`.
    pub fn add(&mut self, text: &str, mut print: impl FnMut(&[u8]) -> fmt::Result) -> fmt::Result {
        for character in text.chars() {
            if character != '\n' {
                self.push(printable(character));
                continue;
            }
            if self.cut {
                self.mark_cut();
            }
            let line = self.line.expose().get(..self.len).unwrap_or_default();
            let printed = print(line);
            self.line.expose_mut().zeroize();
            self.len = 0;
            self.cut = false;
            printed?;
        }
        Ok(())
    }

    /// Adds `character`; from the first one that does not fit, the rest of
    /// the line is cut, which [`Self::mark_cut`] shows.
    fn push(&mut self, character: char) {
        let mut buffer = [0; 4];
        let bytes = character.encode_utf8(&mut buffer).as_bytes();
        let end = self.len.saturating_add(bytes.len());
        match self.line.expose_mut().get_mut(self.len..end) {
            Some(slot) if !self.cut => {
                slot.copy_from_slice(bytes);
                self.len = end;
            }
            _ => self.cut = true,
        }
    }

    /// Ends a line that was cut in `~`, in place of its last character when
    /// there is no room after it.
    fn mark_cut(&mut self) {
        let line = self.line.expose_mut();
        let held = line.get(..self.len).unwrap_or_default();
        let end = core::str::from_utf8(held)
            .unwrap_or_default()
            .floor_char_boundary(MAX_PRINTED - 1);
        if let Some(slot) = line.get_mut(end) {
            *slot = b'~';
            self.len = end.saturating_add(1);
        }
    }
}

/// The keys the person types, and the screen that shows them.
pub trait Keys {
    /// The next key; `None` once there are no more.
    fn next(&mut self) -> Option<u8>;
    /// Whether the line that comes next was lost, with those after it, which
    /// it tells once.
    fn lost(&mut self) -> bool;
    fn echo(&mut self, bytes: &[u8]);
    /// Reads the keys in the next layout, and shows which it is.
    fn change_layout(&mut self);
}

/// Why a command that may hold the words of a key is refused.
pub const WORDS: &str = "nothing was done: the line has words that may be of a recovery key, so the log does not keep it; those are typed only after unlock user <name> recovery asks for them, and a command may have a mistake";

/// Why a line that lost what `missed` tells is refused, which
/// [`Terminal::refuse`](crate::terminal::Terminal::refuse) says.
#[must_use]
pub const fn refusal(missed: Missed) -> &'static str {
    match missed {
        Missed::Character => {
            "nothing was done: the line has a tab, a character that is not in ASCII or Latin-1, or one typed after Escape or with Alt, and none of them can be typed here"
        }
        Missed::End => {
            "nothing was done: the line is longer than the 256 bytes it can have, one for a plain letter and two or three for others"
        }
        Missed::Ahead => {
            "nothing was done: this line and what was typed after it were lost, since only 640 keys are kept while a program runs"
        }
        Missed::Secret => {
            "nothing was done: a secret can only have plain characters, with no accents, so that every keyboard can type it"
        }
    }
}

/// Waits for a line typed into `editor`, echoed when `shown`; `None` when the
/// keys end first. A hidden line only moves the screen to the next row when
/// it ends, and its echo is never kept; there, a tab changes the layout of the
/// keyboard and starts the line again. A line that lost something is
/// forgotten, since what is left may ask for something else.
pub fn type_line(
    keys: &mut impl Keys,
    editor: &mut Editor,
    shown: bool,
) -> Option<Result<(), Missed>> {
    if keys.lost() {
        keys.echo(b"\n");
        return Some(Err(Missed::Ahead));
    }
    let mut echo = Secret::new(Vec::with_capacity(4 * MAX_LINE));
    loop {
        let key = keys.next()?;
        if !shown && key == b'\t' {
            editor.finish(false);
            keys.change_layout();
            continue;
        }
        echo.expose_mut().clear();
        let done = editor.key(key, &mut |bytes| {
            if shown {
                echo.expose_mut().extend_from_slice(bytes);
            }
        });
        if shown {
            keys.echo(echo.expose());
        } else if done {
            keys.echo(b"\n");
        }
        if done {
            let missed = editor.missed();
            if missed.is_some() {
                editor.finish(false);
            }
            return Some(missed.map_or(Ok(()), Err));
        }
    }
}

/// Shows `prompt` and returns the secret typed after it, never echoed.
pub fn ask_secret<'l>(
    console: &mut impl Console,
    prompt: fmt::Arguments<'_>,
    line: &'l mut Secret<[u8; MAX_LINE]>,
) -> Result<&'l str, fmt::Error> {
    writeln!(console, "{prompt}")?;
    console.ask(line.expose_mut(), false)
}

/// Asks for a new password twice, so that a typing mistake cannot lock the
/// person out. `None` when the two differ.
pub fn ask_new<'l>(
    console: &mut impl Console,
    prompt: fmt::Arguments<'_>,
    new: &'l mut Secret<[u8; MAX_LINE]>,
    again: &mut Secret<[u8; MAX_LINE]>,
) -> Result<Option<&'l str>, fmt::Error> {
    let new = ask_secret(console, prompt, new)?;
    let again = ask_secret(console, format_args!("type it again:"), again)?;
    Ok((new == again).then_some(new))
}

/// Asks `question` once the keys typed before it are dropped, and whether
/// the person typed yes.
pub fn confirmed(question: &str, console: &mut impl Console) -> Result<bool, fmt::Error> {
    if console.drop_pending().is_err() {
        writeln!(
            console,
            "error: the keys typed before could not be dropped; nothing changed"
        )?;
        return Ok(false);
    }
    writeln!(console, "{question}? type yes")?;
    let mut line = [0; MAX_LINE];
    let yes = danger::confirms(console.ask(&mut line, true)?);
    if !yes {
        writeln!(console, "nothing changed")?;
    }
    Ok(yes)
}

/// Whether the person confirms removing the account `name` for good, by
/// typing its name back; `--dry` only shows it, and `--force` does not
/// skip the question.
pub fn removal_confirmed(
    name: &str,
    care: Care,
    console: &mut impl Console,
) -> Result<bool, fmt::Error> {
    if danger::decide(Level::Irreversible, care) == Go::Dry {
        writeln!(console, "user {}", Escaped(name))?;
        writeln!(console, "--dry: nothing changed")?;
        return Ok(false);
    }
    if console.drop_pending().is_err() {
        writeln!(
            console,
            "error: the keys typed before could not be dropped; nothing changed"
        )?;
        return Ok(false);
    }
    writeln!(
        console,
        "removing {} cannot be undone; type its name to go on:",
        Escaped(name)
    )?;
    let mut line = [0; MAX_LINE];
    let typed = console.ask(&mut line, true)? == name;
    if !typed {
        writeln!(console, "nothing changed")?;
    }
    Ok(typed)
}

#[cfg(test)]
mod tests;
#[cfg(test)]
pub(crate) use tests::Person;
