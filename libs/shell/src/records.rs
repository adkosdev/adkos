//! The filters of a pipeline ([docs/shell/grammar.md](../../../docs/shell/grammar.md#filters))
//! applied to records: the kernel's, written `name=value name=value ...`, and
//! the shell's own, whose values hold any text ([`Row`]).
//!
//! A value with a unit compares as what it measures: `size > 10M` against
//! a size in bytes, `age > 7d` against an age in seconds, and
//! `time > 2026-12-01` against a date; a record whose value is of another
//! kind matches only `!=`. A verb or action at the end of a pipeline acts
//! on objects, so it is left to the caller.
//!
//! Attack: `fuzz shell_records`

use alloc::string::String;
use alloc::vec::Vec;
use core::cmp::Ordering;
use core::fmt::{self, Write};
use core::mem;

use crate::grammar::{Compare, Filter, Options, Words};
use crate::units;

pub mod table;

/// Something with named fields, in order.
pub trait Record {
    fn fields(&self) -> impl Iterator<Item = (&str, &str)>;
}

/// A record as the kernel writes it: a value holds no space.
impl Record for &str {
    fn fields(&self) -> impl Iterator<Item = (&str, &str)> {
        self.split(' ').filter_map(|pair| pair.split_once('='))
    }
}

/// A record the shell makes. A value is any text, such as the name of a
/// file, and is never read for fields of its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row(pub Vec<(&'static str, String)>);

impl Record for Row {
    fn fields(&self) -> impl Iterator<Item = (&str, &str)> {
        self.0.iter().map(|(name, value)| (*name, value.as_str()))
    }
}

/// Why a pipeline cannot run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// A filter after `count`, which leaves one number and no records.
    AfterCount,
}

/// What the filters leave: the first `len` records, in order, shown with
/// only the picked fields, or only their count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct View<'a> {
    /// How many records, at the front, are left.
    pub len: usize,
    /// The fields shown, in this order; every field when `None`.
    pub pick: Option<Words<'a>>,
    /// Whether only `len` is shown, as `count=<len>`.
    pub count: bool,
}

/// How records are written: as a table, which is what a person reads, or
/// as JSON after `--json`, every value a string, so a script never parses
/// the human form and a field never changes type between records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    /// A header line of field names, then one line per record, in columns
    /// ([`table::MAX_COLUMNS`] of at most [`table::MAX_WIDTH`] characters,
    /// the last one and `path` [`table::MAX_LAST`]).
    Table,
    /// A JSON array of objects, or `{"count":N}` after `count`.
    Json,
}

impl Form {
    /// The form a line's `options` ask for.
    #[must_use]
    pub fn of(options: Options) -> Self {
        if options.has("json") {
            Self::Json
        } else {
            Self::Table
        }
    }
}

/// Applies `filters` in order to `records`, moving the records that stay to
/// the front.
///
/// # Errors
///
/// Fails when a filter follows `count`.
pub fn apply<'a>(
    records: &mut [impl Record],
    filters: impl IntoIterator<Item = Filter<'a>>,
) -> Result<View<'a>, Error> {
    let mut view = View {
        len: records.len(),
        pick: None,
        count: false,
    };
    for filter in filters {
        if view.count {
            return Err(Error::AfterCount);
        }
        let shown = records.get_mut(..view.len).unwrap_or_default();
        match filter {
            Filter::Where {
                field,
                compare,
                value,
            } => {
                view.len = retain(shown, |record| {
                    value_of(record, field, view.pick)
                        .is_some_and(|own| matches(own, compare, value))
                });
            }
            Filter::Sort { field, descending } => sort(shown, field, view.pick, descending),
            Filter::Pick(fields) => view.pick = Some(narrow(view.pick, fields)),
            Filter::Count => view.count = true,
            Filter::First(count) => view.len = view.len.min(as_len(count)),
            Filter::Last(count) => {
                let dropped = view.len.saturating_sub(as_len(count));
                shown.rotate_left(dropped);
                view.len = view.len.saturating_sub(dropped);
            }
            Filter::Act { .. } => {}
        }
    }
    Ok(view)
}

/// Writes what `view` leaves of `records` in `form`. As JSON, a record is
/// an object of its fields, in the order `pick` names them or else in its
/// own order, each name once with its first value, and every control
/// character, quote and backslash escaped.
///
/// # Errors
///
/// Fails when `out` does.
pub fn write_as(
    form: Form,
    records: &[impl Record],
    view: View<'_>,
    out: &mut impl Write,
) -> fmt::Result {
    if form == Form::Json {
        return write_json(records, view, out);
    }
    if view.count {
        return writeln!(out, "count={}", view.len);
    }
    table::write(records, view, out)
}

/// Calls `visit` on each field of `record` that is shown: those `pick`
/// names, in its order, or else every field in the record's order, each
/// name once with its first value.
fn each_field(
    record: &impl Record,
    pick: Option<Words<'_>>,
    mut visit: impl FnMut(&str, &str) -> fmt::Result,
) -> fmt::Result {
    match pick {
        Some(names) => {
            for (index, name) in names.iter().enumerate() {
                let first = names.iter().take(index).all(|earlier| earlier != name);
                if let Some(value) = value_of(record, name, None).filter(|_| first) {
                    visit(name, value)?;
                }
            }
        }
        None => {
            for (index, (name, value)) in record.fields().enumerate() {
                if record
                    .fields()
                    .take(index)
                    .all(|(earlier, _)| earlier != name)
                {
                    visit(name, value)?;
                }
            }
        }
    }
    Ok(())
}

fn write_json(records: &[impl Record], view: View<'_>, out: &mut impl Write) -> fmt::Result {
    if view.count {
        return writeln!(out, "{{\"count\":{}}}", view.len);
    }
    out.write_char('[')?;
    for (index, record) in records.iter().take(view.len).enumerate() {
        out.write_str(if index == 0 { "\n" } else { ",\n" })?;
        write_object(record, view.pick, out)?;
    }
    out.write_str(if view.len == 0 { "]\n" } else { "\n]\n" })
}

fn write_object(
    record: &impl Record,
    pick: Option<Words<'_>>,
    out: &mut impl Write,
) -> fmt::Result {
    out.write_char('{')?;
    let mut separator = "";
    each_field(record, pick, |name, value| {
        out.write_str(separator)?;
        write_json_text(name, out)?;
        out.write_char(':')?;
        separator = ",";
        write_json_text(value, out)
    })?;
    out.write_char('}')
}

/// Writes `values` as a JSON array of strings.
///
/// # Errors
///
/// Fails when `out` does.
pub(crate) fn write_json_values<'v>(
    values: impl IntoIterator<Item = &'v str>,
    out: &mut impl Write,
) -> fmt::Result {
    let mut separator = "\n";
    out.write_char('[')?;
    for value in values {
        out.write_str(separator)?;
        write_json_text(value, out)?;
        separator = ",\n";
    }
    out.write_str(if separator == "\n" { "]\n" } else { "\n]\n" })
}

/// Writes `text` as a JSON string.
fn write_json_text(text: &str, out: &mut impl Write) -> fmt::Result {
    out.write_char('"')?;
    for character in text.chars() {
        match character {
            '"' => out.write_str("\\\"")?,
            '\\' => out.write_str("\\\\")?,
            hidden if is_hidden(hidden) => {
                for unit in hidden.encode_utf16(&mut [0; 2]) {
                    write!(out, "\\u{unit:04x}")?;
                }
            }
            other => out.write_char(other)?,
        }
    }
    out.write_char('"')
}

pub(crate) fn write_escaped(text: &str, out: &mut impl Write) -> fmt::Result {
    for character in text.chars() {
        if is_hidden(character) {
            write!(out, "{}", character.escape_unicode())?;
        } else {
            out.write_char(character)?;
        }
    }
    Ok(())
}

/// Whether `character` is written escaped: a control character, which
/// could drive the terminal, a line or paragraph separator, which could
/// break a line, a direction mark or override, which could reorder what
/// the terminal shows, or a space other than the plain one or a character
/// that shows as blank or not at all (Unicode's default ignorable ones), which could fake a column or hide a difference.
#[must_use]
pub fn is_hidden(character: char) -> bool {
    character.is_control()
        || matches!(
            character,
            '\u{a0}'
                | '\u{ad}'
                | '\u{34f}'
                | '\u{61c}'
                | '\u{115f}'..='\u{1160}'
                | '\u{1680}'
                | '\u{17b4}'..='\u{17b5}'
                | '\u{180b}'..='\u{180f}'
                | '\u{2000}'..='\u{200f}'
                | '\u{2028}'..='\u{202f}'
                | '\u{205f}'..='\u{206f}'
                | '\u{2800}'
                | '\u{3000}'
                | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}'
                | '\u{feff}'
                | '\u{ffa0}'
                | '\u{fff0}'..='\u{fffb}'
                | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}'
                | '\u{e0000}'..='\u{e0fff}'
        )
}

fn as_len(count: u32) -> usize {
    usize::try_from(count).unwrap_or(usize::MAX)
}

/// The fields of `fields` that `pick` still shows, so a later `pick` never
/// brings back a field an earlier one dropped. `kept` never holds more
/// than `fields`, so `push` never fails.
fn narrow<'a>(pick: Option<Words<'a>>, fields: Words<'a>) -> Words<'a> {
    let mut kept = Words::new();
    for field in fields.iter().filter(|field| shows(pick, field)) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "`kept` never holds more than `fields`, so the push never fails"
        )]
        let _ = kept.push(field);
    }
    kept
}

fn shows(pick: Option<Words<'_>>, name: &str) -> bool {
    pick.is_none_or(|fields| fields.iter().any(|field| field == name))
}

/// The value of the field `name`, if the record has it and `pick` keeps it.
pub(crate) fn value_of<'r>(
    record: &'r impl Record,
    name: &str,
    pick: Option<Words<'_>>,
) -> Option<&'r str> {
    if !shows(pick, name) {
        return None;
    }
    record
        .fields()
        .find(|&(each, _)| each == name)
        .map(|(_, value)| value)
}

/// Moves the records that `keep` accepts to the front, in order, and
/// returns how many there are.
fn retain<R: Record>(records: &mut [R], mut keep: impl FnMut(&R) -> bool) -> usize {
    let mut kept = 0_usize;
    for index in 0..records.len() {
        if records.get(index).is_some_and(&mut keep) {
            records.swap(kept, index);
            kept = kept.saturating_add(1);
        }
    }
    kept
}

/// Sorts by `field`; records without it go last either way. Ties keep the
/// order of the records' fields, so the result never depends on the
/// order the records came in.
fn sort(records: &mut [impl Record], field: &str, pick: Option<Words<'_>>, descending: bool) {
    records.sort_unstable_by(|a, b| {
        let by_field = match (value_of(a, field, pick), value_of(b, field, pick)) {
            (Some(a), Some(b)) if descending => compare(b, a),
            (Some(a), Some(b)) => compare(a, b),
            (a, b) => b.is_some().cmp(&a.is_some()),
        };
        by_field.then_with(|| a.fields().cmp(b.fields()))
    });
}

fn matches(own: &str, compare_with: Compare, value: &str) -> bool {
    let ordering = ordering(own, value);
    match compare_with {
        Compare::Equal => ordering == Some(Ordering::Equal),
        Compare::NotEqual => ordering != Some(Ordering::Equal),
        Compare::Less => ordering == Some(Ordering::Less),
        Compare::Greater => ordering == Some(Ordering::Greater),
        Compare::AtMost => ordering.is_some_and(Ordering::is_le),
        Compare::AtLeast => ordering.is_some_and(Ordering::is_ge),
        Compare::Like => like(own, value),
        Compare::Has => own.contains(value),
    }
}

/// How a record's own value stands to the value of a `where`, read as what
/// that value is: a date, an amount, or else text. None when the record's
/// value is not of that kind (`unknown` is neither older nor newer than
/// `7d`).
fn ordering(own: &str, value: &str) -> Option<Ordering> {
    match (Value::of(own), Value::of(value)) {
        (_, Value::Text(value)) => Some(own.cmp(value)),
        (own, value) => {
            let same_kind = mem::discriminant(&own) == mem::discriminant(&value);
            same_kind.then(|| own.cmp(&value))
        }
    }
}

/// Orders two values as dates, as amounts (a size in bytes or a duration
/// in seconds) or else as text. Each value is read on its own, so the order
/// is total even when records mix kinds: dates, then amounts, then text.
fn compare(a: &str, b: &str) -> Ordering {
    Value::of(a).cmp(&Value::of(b))
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Value<'a> {
    Date(units::Date),
    Amount(u64),
    Text(&'a str),
}

impl<'a> Value<'a> {
    fn of(text: &'a str) -> Self {
        if let Some(date) = units::date(text) {
            return Self::Date(date);
        }
        match units::size(text).or_else(|| units::duration(text)) {
            Some(amount) => Self::Amount(amount),
            None => Self::Text(text),
        }
    }
}

/// Whether `text` matches `pattern`, where `*` stands for any run of
/// characters. Each piece between stars is taken where it first occurs
/// after the one before, which is enough when `*` is the only wildcard, so
/// it never backtracks and takes time linear in `text` and `pattern`.
pub(crate) fn like(text: &str, pattern: &str) -> bool {
    let mut pieces = pattern.split('*');
    let Some(mut rest) = pieces.next().and_then(|first| text.strip_prefix(first)) else {
        return false;
    };
    let Some(last) = pieces.next_back() else {
        return rest.is_empty();
    };
    for piece in pieces {
        let Some((_, after)) = rest.split_once(piece) else {
            return false;
        };
        rest = after;
    }
    rest.ends_with(last)
}

#[cfg(test)]
mod tests;
