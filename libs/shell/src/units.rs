//! Values with units ([docs/shell/grammar.md](../../../docs/shell/grammar.md#grammar)):
//! sizes such as `10M`, durations such as `15m` and dates such as
//! `2026-12-01T14:30`.
//!
//! Attack: `fuzz shell_line`

use alloc::format;
use alloc::string::String;
use core::time::Duration;

use der::DateTime;

/// A size in bytes: digits, then `K`, `M`, `G` or `T` for powers of 1024,
/// or nothing for bytes.
#[must_use]
pub fn size(text: &str) -> Option<u64> {
    const UNITS: [(char, u32); 4] = [('K', 10), ('M', 20), ('G', 30), ('T', 40)];
    let (digits, shift) = UNITS
        .iter()
        .find_map(|&(unit, shift)| Some((text.strip_suffix(unit)?, shift)))
        .unwrap_or((text, 0));
    number::<u64>(digits)?.checked_mul(1 << shift)
}

/// A duration in seconds: digits, then `s`, `m`, `h`, `d` or `w`.
#[must_use]
pub fn duration(text: &str) -> Option<u64> {
    const UNITS: [(char, u64); 5] = [
        ('s', 1),
        ('m', 60),
        ('h', 3600),
        ('d', 86_400),
        ('w', 604_800),
    ];
    let unit = text.chars().last()?;
    let seconds = UNITS.iter().find(|&&(each, _)| each == unit)?.1;
    number::<u64>(text.strip_suffix(unit)?)?.checked_mul(seconds)
}

/// A day, and a minute of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Date {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
}

impl Date {
    /// Its start in UTC, in nanoseconds since 1970: none before that year, nor
    /// past what 64 bits hold, in 2554.
    #[must_use]
    pub fn nanoseconds(self) -> Option<u64> {
        let (year, month, day) = (self.year, self.month, self.day);
        let date = DateTime::new(year, month, day, self.hour, self.minute, 0).ok()?;
        u64::try_from(date.unix_duration().as_nanos()).ok()
    }
}

/// A date written `2026-12-01`, or `2026-12-01T14:30` with the time.
#[must_use]
pub fn date(text: &str) -> Option<Date> {
    let (day, time) = text
        .split_once('T')
        .map_or((text, None), |(day, time)| (day, Some(time)));
    let [year, month, day] = fixed(day, '-', [4, 2, 2])?;
    let [hour, minute] = match time {
        Some(time) => fixed(time, ':', [2, 2])?,
        None => [0, 0],
    };
    let date = Date {
        year: u16::try_from(year).ok()?,
        month: u8::try_from(month).ok()?,
        day: u8::try_from(day).ok()?,
        hour: u8::try_from(hour).ok()?,
        minute: u8::try_from(minute).ok()?,
    };
    let valid = date.year >= 1
        && (1..=days_in(date.year, date.month)).contains(&date.day)
        && date.hour < 24
        && date.minute < 60;
    valid.then_some(date)
}

/// The date of a file, in nanoseconds since 1970, as [`date`] reads it back to
/// the minute: none for 0, which says that nobody told the time.
#[must_use]
pub fn dated(nanoseconds: u64) -> Option<String> {
    let since_1970 = Some(nanoseconds).filter(|&date| date != 0)?;
    let date = DateTime::from_unix_duration(Duration::from_nanos(since_1970)).ok()?;
    let (year, month, day) = (date.year(), date.month(), date.day());
    let (hour, minute) = (date.hour(), date.minutes());
    Some(format!("{year}-{month:02}-{day:02}T{hour:02}:{minute:02}"))
}

/// `N` numbers of fixed widths split by `separator`.
fn fixed<const N: usize>(text: &str, separator: char, widths: [usize; N]) -> Option<[u32; N]> {
    let mut parts = text.split(separator);
    let mut numbers = [0; N];
    for (slot, width) in numbers.iter_mut().zip(widths) {
        let part = parts.next().filter(|part| part.len() == width)?;
        *slot = number(part)?;
    }
    parts.next().is_none().then_some(numbers)
}

fn days_in(year: u16, month: u8) -> u8 {
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => 0,
    }
}

/// Digits only: no sign, no spaces.
fn number<T: core::str::FromStr>(digits: &str) -> Option<T> {
    let only_digits = !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit());
    only_digits.then(|| digits.parse().ok()).flatten()
}

#[cfg(test)]
mod tests {
    use super::{Date, date, dated, duration, size};

    const MINUTE: u64 = 60_000_000_000;

    #[test]
    fn sizes_are_powers_of_1024() {
        assert_eq!(size("512"), Some(512));
        assert_eq!(size("10K"), Some(10 * 1024));
        assert_eq!(size("10M"), Some(10 << 20));
        assert_eq!(size("2G"), Some(2 << 30));
        assert_eq!(size("1T"), Some(1 << 40));
    }

    #[test]
    fn sizes_refuse_what_is_not_one() {
        for text in [
            "",
            "M",
            "1.5G",
            "-1",
            "+1",
            "1 G",
            "1g",
            "1GB",
            "16777216T",
            "99999999999999999999",
        ] {
            assert_eq!(size(text), None, "{text}");
        }
        assert_eq!(size("16777215T"), Some(16_777_215 << 40));
    }

    #[test]
    fn durations_are_in_seconds() {
        assert_eq!(duration("30s"), Some(30));
        assert_eq!(duration("15m"), Some(900));
        assert_eq!(duration("2h"), Some(7200));
        assert_eq!(duration("7d"), Some(604_800));
        assert_eq!(duration("2w"), Some(1_209_600));
        for text in [
            "",
            "s",
            "30",
            "1y",
            "1.5h",
            "-1s",
            "1é",
            "30000000000000000w",
        ] {
            assert_eq!(duration(text), None, "{text}");
        }
    }

    #[test]
    fn a_date_is_shown_to_the_minute_and_none_is_not() {
        assert_eq!(dated(0), None);
        for (nanoseconds, shown) in [
            (1, "1970-01-01T00:00"),
            (1_709_251_199_999_999_999, "2024-02-29T23:59"),
            (1_796_565_729_000_000_000, "2026-12-06T14:02"),
            (u64::MAX, "2554-07-21T23:34"),
        ] {
            assert_eq!(dated(nanoseconds).as_deref(), Some(shown));
            let back = date(shown).and_then(Date::nanoseconds);
            assert_eq!(back, Some(nanoseconds / MINUTE * MINUTE));
        }
    }

    #[test]
    fn dates_are_checked_against_the_calendar() {
        let day = Date {
            year: 2026,
            month: 12,
            day: 1,
            hour: 0,
            minute: 0,
        };
        assert_eq!(date("2026-12-01"), Some(day));
        assert_eq!(
            date("2026-12-01T14:30"),
            Some(Date {
                hour: 14,
                minute: 30,
                ..day
            })
        );
        assert!(date("2024-02-29").is_some());
        assert!(date("2000-02-29").is_some());
        for text in [
            "",
            "2026-1-01",
            "2026-13-01",
            "2026-00-10",
            "2026-02-29",
            "1900-02-29",
            "2026-04-31",
            "0000-01-01",
            "2026-12-01T24:00",
            "2026-12-01T12:60",
            "2026-12-01T",
            "2026-12-01T1:30",
            "2026-12-01-01",
            "+026-12-01",
            "2026-12-01T14:30:00",
        ] {
            assert_eq!(date(text), None, "{text}");
        }
    }
}
