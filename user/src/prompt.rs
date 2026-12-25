//! What the shell asks the person at the console: secrets, and whether to go
//! on with a step that removes or replaces something.
//!
//! Attack: `mutants user/src/prompt.rs`

use core::fmt::{self, Write};

use adkos_console::MAX_LINE;
use adkos_crypto::Secret;
use adkos_shell::Escaped;
use adkos_shell::danger::{self, Care, Go, Level};

use crate::Error;

/// The console, with the person who types at it.
pub trait Console: Write {
    /// Drops the keys already typed, so that a question is answered only by
    /// what is typed after it.
    fn drop_pending(&mut self) -> Result<(), Error>;
    /// The line the person types next, trimmed, echoed when `shown`; an
    /// empty one when it is not text.
    fn ask<'l>(&mut self, line: &'l mut [u8; MAX_LINE], shown: bool)
    -> Result<&'l str, fmt::Error>;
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
