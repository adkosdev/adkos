//! The time of day in the grammar: `set sys time now=2026-12-31T14:30`, in UTC.
//!
//! Attack: `fuzz shell_line`

use alloc::string::String;
use core::fmt::{self, Display, Formatter};

use crate::grammar::{Head, Kind, Line, Object, Verb};
use crate::units;

/// Why a `set` on `sys` cannot run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// The line is another `set` than that of the time.
    Other,
    /// There is no such date, or it cannot be told.
    Date,
}

impl Display for Refused {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Other => {
                "only the time of sys can be set, in UTC, as in set sys time now=2026-12-31T14:30"
            }
            Self::Date => {
                "that is no date from 2026 to 2553 with its minute, as in now=2026-12-31T14:30"
            }
        })
    }
}

/// The time that `line` sets, in nanoseconds since 1970, or `None` when it is no
/// `set` on `sys`.
#[must_use]
pub fn ask(line: &Line<'_>) -> Option<Result<u64, Refused>> {
    let (
        Head::Verb(Verb::Set),
        Some(Object::System {
            kind: Kind::Sys,
            words,
        }),
    ) = (line.head, line.object)
    else {
        return None;
    };
    let time = line.only_field("now").filter(|_| words.iter().eq(["time"]));
    let Some(time) = time else {
        return Some(Err(Refused::Other));
    };
    let time = Some(time)
        .filter(|time| time.contains('T'))
        .and_then(units::date)
        .and_then(units::Date::nanoseconds);
    Some(time.ok_or(Refused::Date))
}

/// The kernel's `records` of `sys`, with the time of day in the one of its clock:
/// `now` tells it, in nanoseconds since 1970, and is not asked without that one.
#[must_use]
pub fn with_now(records: &str, now: impl FnOnce() -> Option<u64>) -> String {
    let is_time = |record: &str| record.starts_with("name=time ");
    let now = records.lines().any(is_time).then(now).flatten();
    let now = now.and_then(units::dated);
    let mut told = String::new();
    for record in records.lines() {
        told.push_str(record);
        if let Some(now) = now.as_ref().filter(|_| is_time(record)) {
            told.push_str(" now=");
            told.push_str(now);
        }
        told.push('\n');
    }
    told
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use super::*;

    const MINUTE: u64 = 60_000_000_000;

    fn asked(line: &str) -> Option<Result<u64, Refused>> {
        ask(&Line::parse(line).unwrap())
    }

    #[test]
    fn the_time_is_set_by_its_date_and_minute() {
        assert_eq!(
            asked("set sys time now=1970-01-02T00:01"),
            Some(Ok(1441 * MINUTE))
        );
        assert_eq!(
            asked("set sys time now=2026-01-01T00:00"),
            Some(Ok(1_767_225_600_000_000_000))
        );
    }

    #[test]
    fn any_other_set_on_sys_is_refused() {
        for line in [
            "set sys time boot=2026-12-31T14:30",
            "set sys time now=2026-12-31T14:30 now=2026-12-31T14:31",
            "set sys time",
            "set sys now=2026-12-31T14:30",
            "set sys mem now=2026-12-31T14:30",
            "set sys time 1 now=2026-12-31T14:30",
            "set sys time now=2026-12-31T14:30 --dry",
            "set sys time now=2026-12-31T14:30 | count",
            "set sys time now=2026-12-31T14:30 > a",
        ] {
            assert_eq!(asked(line), Some(Err(Refused::Other)), "{line}");
        }
        for line in ["get sys time", "set dev input layout=es"] {
            assert_eq!(asked(line), None, "{line}");
        }
        for date in [
            "2026-12-31",
            "2026-02-30T14:30",
            "1969-12-31T23:59",
            "2555-01-01T00:00",
            "14:30",
        ] {
            let line = alloc::format!("set sys time now={date}");
            assert_eq!(asked(&line), Some(Err(Refused::Date)), "{line}");
        }
        let example = Refused::Other.to_string();
        let (_, example) = example.split_once("as in ").unwrap();
        assert!(asked(example).is_some_and(|time| time.is_ok()), "{example}");
    }

    #[test]
    fn only_the_record_of_the_time_tells_the_date() {
        let records = "name=mem free=9\nname=time ticks=7\n";
        assert_eq!(
            with_now(records, || Some(1441 * MINUTE)),
            "name=mem free=9\nname=time ticks=7 now=1970-01-02T00:01\n"
        );
        assert_eq!(with_now(records, || None), records);
        assert_eq!(with_now("name=mem\n", || unreachable!()), "name=mem\n");
    }
}
