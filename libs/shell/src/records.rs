//! The filters of a pipeline ([docs/shell.md](../../../docs/shell.md#filters))
//! applied to records written `name=value name=value ...`.
//!
//! A value with a unit compares as what it measures: `size > 10M` against
//! a size in bytes, `age > 7d` against an age in seconds, and
//! `time > 2026-12-01` against a date. A verb or action at the end of a
//! pipeline acts on objects, so it is left to the caller.

use core::cmp::Ordering;
use core::fmt::{self, Write};

use crate::grammar::{Compare, Filter, Words};
use crate::units;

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
    pub len: usize,
    pub pick: Option<Words<'a>>,
    pub count: bool,
}

/// Applies `filters` in order to `records`, moving the records that stay to
/// the front.
///
/// # Errors
///
/// Fails when a filter follows `count`.
pub fn apply<'a>(
    records: &mut [&str],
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
            Filter::Pick(fields) => view.pick = Some(fields),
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

/// Writes what `view` leaves of `records`, one record per line.
///
/// # Errors
///
/// Fails when `out` does.
pub fn write(records: &[&str], view: View<'_>, out: &mut impl Write) -> fmt::Result {
    if view.count {
        return writeln!(out, "count={}", view.len);
    }
    for record in records.iter().take(view.len) {
        let mut separator = "";
        for (name, value) in fields(record).filter(|&(name, _)| shows(view.pick, name)) {
            write!(out, "{separator}{name}={value}")?;
            separator = " ";
        }
        writeln!(out)?;
    }
    Ok(())
}

fn as_len(count: u32) -> usize {
    usize::try_from(count).unwrap_or(usize::MAX)
}

fn fields(record: &str) -> impl Iterator<Item = (&str, &str)> {
    record.split(' ').filter_map(|pair| pair.split_once('='))
}

fn shows(pick: Option<Words<'_>>, name: &str) -> bool {
    pick.is_none_or(|fields| fields.iter().any(|field| field == name))
}

/// The value of the field `name`, if the record has it and `pick` keeps it.
fn value_of<'r>(record: &'r str, name: &str, pick: Option<Words<'_>>) -> Option<&'r str> {
    if !shows(pick, name) {
        return None;
    }
    fields(record)
        .find(|&(each, _)| each == name)
        .map(|(_, value)| value)
}

/// Moves the records that `keep` accepts to the front, in order, and
/// returns how many there are.
fn retain(records: &mut [&str], mut keep: impl FnMut(&str) -> bool) -> usize {
    let mut kept = 0_usize;
    for index in 0..records.len() {
        if records.get(index).is_some_and(|record| keep(record)) {
            records.swap(kept, index);
            kept = kept.saturating_add(1);
        }
    }
    kept
}

/// Sorts by `field`; records without it go last either way.
fn sort(records: &mut [&str], field: &str, pick: Option<Words<'_>>, descending: bool) {
    records.sort_unstable_by(
        |a, b| match (value_of(a, field, pick), value_of(b, field, pick)) {
            (Some(a), Some(b)) if descending => compare(b, a),
            (Some(a), Some(b)) => compare(a, b),
            (a, b) => b.is_some().cmp(&a.is_some()),
        },
    );
}

fn matches(own: &str, compare_with: Compare, value: &str) -> bool {
    match compare_with {
        Compare::Equal => compare(own, value).is_eq(),
        Compare::NotEqual => compare(own, value).is_ne(),
        Compare::Less => compare(own, value).is_lt(),
        Compare::Greater => compare(own, value).is_gt(),
        Compare::AtMost => compare(own, value).is_le(),
        Compare::AtLeast => compare(own, value).is_ge(),
        Compare::Like => like(own, value),
        Compare::Has => own.contains(value),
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
/// characters. It backtracks only to the last `*`, so it takes at most
/// `text.len() * pattern.len()` steps.
fn like(text: &str, pattern: &str) -> bool {
    let (text, pattern) = (text.as_bytes(), pattern.as_bytes());
    let (mut at, mut next) = (0_usize, 0_usize);
    let mut star: Option<(usize, usize)> = None;
    loop {
        match (pattern.get(next), text.get(at)) {
            (Some(b'*'), _) => {
                next = next.saturating_add(1);
                star = Some((next, at));
            }
            (Some(wanted), Some(got)) if wanted == got => {
                next = next.saturating_add(1);
                at = at.saturating_add(1);
            }
            (_, Some(_)) => {
                let Some((after_star, from)) = star else {
                    return false;
                };
                let from = from.saturating_add(1);
                (next, at, star) = (after_star, from, Some((after_star, from)));
            }
            (None, None) => return true,
            (Some(_), None) => return false,
        }
    }
}

#[cfg(test)]
mod tests;
