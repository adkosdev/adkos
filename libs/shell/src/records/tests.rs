extern crate std;

use std::string::String;
use std::vec::Vec;

use super::{Error, apply, like, write};
use crate::grammar::Line;

const PROCESSES: [&str; 5] = [
    "id=1 name=init cpu=2 mem=1048576 age=864000",
    "id=7 name=web cpu=40 mem=52428800 age=3600",
    "id=9 name=backup cpu=40 mem=10485760 age=60",
    "id=12 name=shell cpu=5 mem=2097152 age=7200",
    "id=15 name=idle mem=0 age=10",
];

/// Runs the filters of `line` over the processes and gives what it writes.
fn run(line: &str) -> Result<String, Error> {
    let parsed = Line::parse(line).unwrap_or_else(|error| panic!("{line}: {error}"));
    let mut records = PROCESSES;
    let view = apply(&mut records, parsed.filters.iter())?;
    let mut out = String::new();
    write(&records, view, &mut out).unwrap_or_else(|error| panic!("{error}"));
    Ok(out)
}

fn names(line: &str) -> Vec<String> {
    run(&std::format!("{line} | pick name"))
        .unwrap_or_else(|error| panic!("{line}: {error:?}"))
        .lines()
        .map(|line| line.trim_start_matches("name=").into())
        .collect()
}

#[test]
fn where_compares_values_with_units_as_what_they_measure() {
    assert_eq!(names("ls proc | where mem > 10M"), ["web"]);
    assert_eq!(names("ls proc | where mem >= 10M"), ["web", "backup"]);
    assert_eq!(names("ls proc | where age > 1d"), ["init"]);
    assert_eq!(names("ls proc | where age < 1h"), ["backup", "idle"]);
    assert_eq!(names("ls proc | where cpu = 40"), ["web", "backup"]);
    assert_eq!(names("ls proc | where cpu != 40"), ["init", "shell"]);
    assert_eq!(
        names("ls proc | where name like *e*"),
        ["web", "shell", "idle"]
    );
    assert_eq!(names("ls proc | where name has ack"), ["backup"]);
}

#[test]
fn dates_compare_as_dates() {
    let mut records = [
        "time=2026-11-30T23:59 n=a",
        "time=2026-12-01 n=b",
        "time=2026-12-02T00:01 n=c",
    ];
    let line =
        Line::parse("ls log | where time >= 2026-12-01").unwrap_or_else(|error| panic!("{error}"));
    let view = apply(&mut records, line.filters.iter()).unwrap_or_else(|error| panic!("{error:?}"));
    assert_eq!(
        records.get(..view.len),
        Some(&["time=2026-12-01 n=b", "time=2026-12-02T00:01 n=c"][..])
    );
}

#[test]
fn sort_puts_records_without_the_field_last_either_way() {
    let ascending = names("ls proc | sort cpu");
    assert_eq!(ascending.first().map(String::as_str), Some("init"));
    assert_eq!(ascending.last().map(String::as_str), Some("idle"));
    let descending = names("ls proc | sort cpu desc");
    assert_eq!(descending.get(2).map(String::as_str), Some("shell"));
    assert_eq!(descending.last().map(String::as_str), Some("idle"));
    assert_eq!(
        names("ls proc | sort mem desc | first 2"),
        ["web", "backup"]
    );
}

#[test]
fn first_last_and_count_cut_the_list() {
    assert_eq!(names("ls proc | first 2"), ["init", "web"]);
    assert_eq!(names("ls proc | last 2"), ["shell", "idle"]);
    assert_eq!(
        names("ls proc | last 50"),
        ["init", "web", "backup", "shell", "idle"]
    );
    assert_eq!(
        run("ls proc | where cpu = 40 | count"),
        Ok("count=2\n".into())
    );
    assert_eq!(run("ls proc | count | first 1"), Err(Error::AfterCount));
}

#[test]
fn pick_keeps_fields_and_hides_the_rest_from_later_filters() {
    assert_eq!(
        run("ls proc | where id = 7 | pick name cpu"),
        Ok("name=web cpu=40\n".into())
    );
    assert_eq!(
        run("ls proc | pick name | where cpu = 40"),
        Ok(String::new())
    );
}

#[test]
fn a_verb_at_the_end_is_left_to_the_caller() {
    assert_eq!(
        run("ls proc | where cpu = 40 | stop --force"),
        run("ls proc | where cpu = 40")
    );
}

#[test]
fn like_matches_a_star_as_any_run() {
    for (text, pattern) in [
        ("a.log", "*.log"),
        ("", "*"),
        ("abc", "a*c"),
        ("aXbXc", "a*b*c"),
        ("ñandú", "ñ*ú"),
        ("aaa", "a*a*a"),
    ] {
        assert!(like(text, pattern), "{text} {pattern}");
    }
    for (text, pattern) in [
        ("a.log", "*.txt"),
        ("abc", "a*d"),
        ("ab", "abc"),
        ("abc", "ab"),
        ("", "a"),
    ] {
        assert!(!like(text, pattern), "{text} {pattern}");
    }
    let long = "a".repeat(4096);
    assert!(!like(&long, &std::format!("{}b", "*a".repeat(64))));
}

#[test]
fn sorting_records_of_mixed_kinds_never_panics() {
    let mut records = [
        "v=1M",
        "v=b",
        "v=2026-12-01",
        "v=1048576",
        "v=a",
        "v=1s",
        "v=2",
        "v=60s",
        "v=1m",
        "v=2026-01-01",
        "v=",
        "v=10",
        "v=x",
        "v=3G",
        "v=9",
        "v=0",
        "v=z",
        "v=1w",
        "v=7d",
        "v=aa",
        "v=2026-12-01T00:00",
        "v=5",
    ];
    let line = Line::parse("ls | sort v").unwrap_or_else(|error| panic!("{error}"));
    let view = apply(&mut records, line.filters.iter()).unwrap_or_else(|error| panic!("{error:?}"));
    assert_eq!(records.first(), Some(&"v=2026-01-01"));
    assert_eq!(records.get(view.len.saturating_sub(1)), Some(&"v=z"));
}
