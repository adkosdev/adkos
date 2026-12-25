//! The table view: one column per field, named in a header line, and one
//! line per record, padded so the columns line up.
//!
//! Attack: `fuzz shell_records`

use core::fmt::{self, Write};

use super::{Record, View, is_hidden, value_of};
use crate::grammar::Words;

/// The most columns a table shows; the fields past them are shown with
/// `--json`.
pub const MAX_COLUMNS: usize = 16;
/// The widest a column grows but the last; a longer value is cut and ends
/// in `~`.
pub const MAX_WIDTH: usize = 32;
/// The widest the last column grows, and one named `path`: they hold the
/// longest texts, and two paths often differ only at their ends.
pub const MAX_LAST: usize = 160;
/// What a record without the column's field shows.
const MISSING: &str = "-";

/// The names of the columns, in the order `pick` names them or else the
/// order the records first show them, and whether some field was left out
/// for want of room.
struct Columns<'r> {
    names: [&'r str; MAX_COLUMNS],
    len: usize,
    left_out: bool,
}

impl<'r> Columns<'r> {
    fn of(records: &'r [impl Record], pick: Option<Words<'r>>) -> Self {
        let mut columns = Self {
            names: [""; MAX_COLUMNS],
            len: 0,
            left_out: false,
        };
        let held = |name: &str| {
            records
                .iter()
                .any(|record| value_of(record, name, None).is_some())
        };
        match pick {
            Some(names) => names
                .iter()
                .filter(|name| held(name))
                .for_each(|name| columns.add(name)),
            None => records
                .iter()
                .flat_map(Record::fields)
                .for_each(|(name, _)| columns.add(name)),
        }
        columns
    }

    fn add(&mut self, name: &'r str) {
        if self.names().contains(&name) {
            return;
        }
        match self.names.get_mut(self.len) {
            Some(slot) => {
                *slot = name;
                self.len = self.len.saturating_add(1);
            }
            None => self.left_out = true,
        }
    }

    fn names(&self) -> &[&'r str] {
        self.names.get(..self.len).unwrap_or_default()
    }
}

/// Writes what `view` leaves of `records` as a table: nothing when no
/// record is left, and a line that says so when no field of theirs is
/// shown.
pub fn write<'r>(records: &'r [impl Record], view: View<'r>, out: &mut impl Write) -> fmt::Result {
    let shown = records.get(..view.len).unwrap_or(records);
    let columns = Columns::of(shown, view.pick);
    if columns.len == 0 {
        return match shown.len() {
            0 => Ok(()),
            len => writeln!(out, "({len} records, none with a field to show)"),
        };
    }
    let mut widths = [0; MAX_COLUMNS];
    for (index, (width, &name)) in widths.iter_mut().zip(columns.names()).enumerate() {
        let last = index.saturating_add(1) == columns.len;
        let widest = if last || name == "path" {
            MAX_LAST
        } else {
            MAX_WIDTH
        };
        *width = shown
            .iter()
            .map(|record| shown_width(value_of(record, name, None).unwrap_or(MISSING), last))
            .fold(shown_width(name, last), usize::max)
            .min(widest);
    }
    let widths = widths.get(..columns.len).unwrap_or_default();
    write_row(columns.names().iter().copied(), widths, out)?;
    for record in shown {
        let cells = columns
            .names()
            .iter()
            .map(|name| value_of(record, name, None).unwrap_or(MISSING));
        write_row(cells, widths, out)?;
    }
    if columns.left_out {
        writeln!(
            out,
            "(more fields than the table holds; --json shows them all)"
        )?;
    }
    Ok(())
}

fn write_row<'c>(
    cells: impl Iterator<Item = &'c str>,
    widths: &[usize],
    out: &mut impl Write,
) -> fmt::Result {
    let mut pending = 0_usize;
    for (index, (cell, &width)) in cells.zip(widths).enumerate() {
        let last = index.saturating_add(1) == widths.len();
        if !cell.is_empty() {
            for _ in 0..pending {
                out.write_char(' ')?;
            }
            pending = 0;
        }
        let written = write_cut(cell, last, width, out)?;
        pending = pending.saturating_add(width.saturating_add(2).saturating_sub(written));
    }
    out.write_char('\n')
}

/// Writes `text` as [`pieces`] gives it, cut to `width` characters with a
/// final `~` when longer, and gives how many characters it wrote. An escape
/// is never cut in two.
fn write_cut(
    text: &str,
    last: bool,
    width: usize,
    out: &mut impl Write,
) -> Result<usize, fmt::Error> {
    let fits = shown_width(text, last) <= width;
    let room = if fits { width } else { width.saturating_sub(1) };
    let mut written = 0_usize;
    for (character, escaped) in pieces(text, last) {
        let piece = piece_width((character, escaped));
        if written.saturating_add(piece) > room {
            break;
        }
        if escaped {
            write!(out, "{}", character.escape_unicode())?;
        } else {
            out.write_char(character)?;
        }
        written = written.saturating_add(piece);
    }
    if !fits {
        out.write_char('~')?;
        written = written.saturating_add(1);
    }
    Ok(written)
}

/// The characters of a cell, each with whether it is escaped: a hidden one,
/// a space that ends the cell and, but in the `last` column, where a line of
/// text may start with some, one that starts it or follows another. Two
/// spaces divide columns, so a value with them could fake one.
fn pieces(text: &str, last: bool) -> impl Iterator<Item = (char, bool)> {
    let mut before = ' ';
    let mut rest = text.chars();
    core::iter::from_fn(move || {
        let character = rest.next()?;
        let ends = rest.as_str().is_empty();
        let divides = character == ' ' && (ends || (before == ' ' && !last));
        before = character;
        Some((character, divides || is_hidden(character)))
    })
}

/// How many characters `text` takes once escaped.
fn shown_width(text: &str, last: bool) -> usize {
    pieces(text, last)
        .map(piece_width)
        .fold(0, usize::saturating_add)
}

fn piece_width((character, escaped): (char, bool)) -> usize {
    if escaped {
        character.escape_unicode().count()
    } else {
        1
    }
}
