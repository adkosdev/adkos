extern crate std;

use std::string::String;
use std::vec::Vec;

use core::fmt::{self, Write};

use super::{Error, Form, Row, View, apply, each_field, like, table, write_as, write_escaped};
use crate::grammar::Line;

const PROCESSES: &[&str] = &[
    "id=1 name=init cpu=2 mem=1048576 age=864000",
    "id=7 name=web cpu=40 mem=52428800 age=3600",
    "id=9 name=backup cpu=40 mem=10485760 age=60",
    "id=12 name=shell cpu=5 mem=2097152 age=7200",
    "id=15 name=idle mem=0 age=10",
];

/// Writes what `view` leaves of `records` as one line of `name=value`
/// fields each, which the tests read more easily than a table.
fn write(records: &[&str], view: View<'_>, out: &mut impl Write) -> fmt::Result {
    if view.count {
        return writeln!(out, "count={}", view.len);
    }
    for record in records.iter().take(view.len) {
        let mut separator = "";
        each_field(record, view.pick, |name, value| {
            out.write_str(separator)?;
            write_escaped(name, out)?;
            out.write_char('=')?;
            separator = " ";
            write_escaped(value, out)
        })?;
        writeln!(out)?;
    }
    Ok(())
}

/// Runs the filters of `line` over the processes and gives what it writes.
fn run(line: &str) -> Result<String, Error> {
    let parsed = Line::parse(line).unwrap_or_else(|error| panic!("{line}: {error}"));
    let mut records = PROCESSES.to_vec();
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

/// Runs the filters of `line` over `records` and gives what it writes.
fn run_over<const N: usize>(mut records: [&str; N], line: &str) -> String {
    let parsed = Line::parse(line).unwrap_or_else(|error| panic!("{line}: {error}"));
    let view =
        apply(&mut records, parsed.filters.iter()).unwrap_or_else(|error| panic!("{error:?}"));
    let mut out = String::new();
    write(&records, view, &mut out).unwrap_or_else(|error| panic!("{error}"));
    out
}

#[test]
fn where_orders_only_values_of_the_kind_it_compares_with() {
    let ages = ["n=a age=unknown", "n=b age=10", "n=c age=2026-12-01"];
    assert_eq!(run_over(ages, "ls log | where age > 7d | pick n"), "");
    assert_eq!(run_over(ages, "ls log | where age < 7d | pick n"), "n=b\n");
    assert_eq!(
        run_over(ages, "ls log | where age != 7d | pick n"),
        "n=a\nn=b\nn=c\n"
    );
    assert_eq!(
        run_over(ages, "ls log | where age < b | pick n"),
        "n=b\nn=c\n"
    );
}

#[test]
fn a_record_is_written_on_one_line_without_control_characters() {
    let out = run_over(["name=a\nname=forged", "name=\u{1b}[2Jb"], "ls proc");
    assert_eq!(out.lines().count(), 2, "{out:?}");
    assert!(!out.contains('\u{1b}'), "{out:?}");
}

#[test]
fn pick_writes_the_fields_in_the_order_it_names_them() {
    assert_eq!(
        run("ls proc | where id = 7 | pick cpu name"),
        Ok("cpu=40 name=web\n".into())
    );
}

#[test]
fn a_later_pick_never_brings_back_a_field_an_earlier_one_dropped() {
    assert_eq!(
        run("ls proc | where id = 7 | pick name | pick cpu name"),
        Ok("name=web\n".into())
    );
}

/// What `like` should answer, by trying every run a `*` can stand for.
fn like_by_search(text: &[u8], pattern: &[u8]) -> bool {
    match pattern.split_first() {
        None => text.is_empty(),
        Some((b'*', rest)) => {
            (0..=text.len()).any(|at| like_by_search(text.get(at..).unwrap_or_default(), rest))
        }
        Some((wanted, rest)) => text
            .split_first()
            .is_some_and(|(got, text)| got == wanted && like_by_search(text, rest)),
    }
}

/// Every text of at most `longest` letters drawn from `letters`.
fn words(letters: &[u8], longest: usize) -> Vec<String> {
    let mut all = std::vec![String::new()];
    let mut last = all.clone();
    for _ in 0..longest {
        last = last
            .iter()
            .flat_map(|word| {
                letters
                    .iter()
                    .map(move |&letter| std::format!("{word}{}", char::from(letter)))
            })
            .collect();
        all.extend(last.iter().cloned());
    }
    all
}

#[test]
fn like_agrees_with_a_full_search() {
    let patterns = words(b"ab*", 4);
    for text in &words(b"ab", 5) {
        for pattern in &patterns {
            assert_eq!(
                like(text, pattern),
                like_by_search(text.as_bytes(), pattern.as_bytes()),
                "{text} {pattern}"
            );
        }
    }
}

fn table(records: &[&str], line: &str) -> String {
    let parsed = Line::parse(line).unwrap_or_else(|error| panic!("{line}: {error}"));
    let mut records = records.to_vec();
    let view =
        apply(&mut records, parsed.filters.iter()).unwrap_or_else(|error| panic!("{error:?}"));
    let mut out = String::new();
    write_as(Form::Table, &records, view, &mut out).unwrap_or_else(|error| panic!("{error}"));
    out
}

#[test]
fn a_table_lines_up_its_columns_and_marks_what_a_record_lacks() {
    assert_eq!(
        table(PROCESSES, "ls | where cpu > 4 | pick name cpu"),
        "name    cpu\nweb     40\nbackup  40\nshell   5\n"
    );
    assert_eq!(table(&["a=1", "b=22 a=3"], "ls"), "a  b\n1  -\n3  22\n");
    assert_eq!(table(PROCESSES, "ls | where cpu > 99"), "");
    assert_eq!(table(PROCESSES, "ls | count"), "count=5\n");
}

#[test]
fn a_table_cuts_long_values_and_escapes_controls() {
    let long = std::format!("name={} id=1", "x".repeat(100));
    let out = table(&[&long], "ls");
    let row = out.lines().nth(1).unwrap_or_default();
    assert!(
        row.starts_with(&std::format!("{}~  1", "x".repeat(31))),
        "{row}"
    );
    let hostile = "name=\u{1b}[2J\u{202e}evil id=2";
    let out = table(&[hostile], "ls");
    assert!(
        !out.contains('\u{1b}') && !out.contains('\u{202e}'),
        "{out}"
    );
    let escapes = std::format!("name={} id=3", "\u{7}".repeat(40));
    let out = table(&[&escapes], "ls");
    let row = out.lines().nth(1).unwrap_or_default();
    assert!(
        row.starts_with("\\u{7}\\u{7}\\u{7}\\u{7}\\u{7}\\u{7}~   3"),
        "{row}"
    );
}

#[test]
fn a_table_holds_its_limit_of_columns_and_says_what_it_leaves_out() {
    let absurd = if cfg!(miri) { 200 } else { 2_000 };
    for count in [
        table::MAX_COLUMNS,
        table::MAX_COLUMNS + 1,
        10 * table::MAX_COLUMNS,
        absurd,
    ] {
        let mut record = String::new();
        for index in 0..count {
            core::fmt::Write::write_fmt(&mut record, format_args!("f{index}=v "))
                .unwrap_or_default();
        }
        let out = table(&[record.trim_end()], "ls");
        let header = out.lines().next().unwrap_or_default();
        assert_eq!(
            header.split_whitespace().count(),
            count.min(table::MAX_COLUMNS)
        );
        assert_eq!(
            out.contains("--json shows them all"),
            count > table::MAX_COLUMNS,
            "{count}"
        );
    }
}

#[test]
fn a_table_keeps_the_order_pick_names() {
    assert_eq!(
        table(&["cpu=1", "name=a cpu=2"], "ls | pick name cpu"),
        "name  cpu\n-     1\na     2\n"
    );
    assert_eq!(
        table(&["a=1", "a=2"], "ls | pick none"),
        "(2 records, none with a field to show)\n"
    );
    assert_eq!(table(&["a=1 b=", "a=22 b=x"], "ls"), "a   b\n1\n22  x\n");
}

#[test]
fn a_table_escapes_spaces_that_would_fake_a_column() {
    for sly in [
        '\u{a0}', '\u{2003}', '\u{3000}', '\u{200b}', '\u{feff}', '\u{61c}',
    ] {
        let record = std::format!("name=a{sly}b id=1");
        let out = table(&[&record], "ls");
        assert!(!out.contains(sly), "{out:?}");
    }
}

#[test]
fn the_last_column_grows_to_max_last() {
    let absurd = if cfg!(miri) { 2_000 } else { 100_000 };
    for length in [
        table::MAX_LAST,
        table::MAX_LAST + 1,
        10 * table::MAX_LAST,
        absurd,
    ] {
        let long = "x".repeat(length);
        let record = std::format!("first={long} last={long}");
        let view = View {
            len: 1,
            pick: None,
            count: false,
        };
        let mut out = String::new();
        write_as(Form::Table, &[record.as_str()], view, &mut out).unwrap();
        let row = out.lines().last().unwrap();
        let whole = table::MAX_WIDTH + 2 + table::MAX_LAST;
        assert_eq!(row.len(), whole, "{length}");
        assert_eq!(row.ends_with('~'), length > table::MAX_LAST, "{length}");
    }
}

#[test]
fn a_value_of_a_row_is_never_read_for_fields() {
    let row = |name: &str, kind: &str| Row(std::vec![("name", name.into()), ("kind", kind.into())]);
    let mut rows = [
        row("a kind=dir", "file"),
        row("my notes", "dir"),
        row("", "file"),
    ];
    let line = Line::parse("ls | where kind = file | sort name").unwrap();
    let view = apply(&mut rows, line.filters.iter()).unwrap();
    let mut table = String::new();
    write_as(Form::Table, &rows, view, &mut table).unwrap();
    assert_eq!(
        table,
        "name        kind\n            file\na kind=dir  file\n"
    );
    let mut json = String::new();
    write_as(Form::Json, &rows[1..2], View { len: 1, ..view }, &mut json).unwrap();
    assert_eq!(json, "[\n{\"name\":\"a kind=dir\",\"kind\":\"file\"}\n]\n");
}

#[test]
fn spaces_in_a_name_cannot_fake_a_column_or_another_name() {
    let shown = |line: &str, names: &[&str]| {
        let row = |name: &&str| Row(std::vec![("name", (*name).into()), ("kind", "file".into())]);
        let mut rows: std::vec::Vec<Row> = names.iter().map(row).collect();
        let line = Line::parse(line).unwrap();
        let view = apply(&mut rows, line.filters.iter()).unwrap();
        let mut out = String::new();
        write_as(Form::Table, &rows, view, &mut out).unwrap();
        out
    };
    assert_eq!(
        shown("ls", &["b", "b ", "my notes", "a  dir", " c"]),
        "name         kind\n\
         b            file\n\
         b\\u{20}      file\n\
         my notes     file\n\
         a \\u{20}dir  file\n\
         \\u{20}c      file\n"
    );
    assert_eq!(
        shown("ls | pick name", &["b ", "  indented  "]),
        "name\nb\\u{20}\n  indented \\u{20}\n"
    );
}

#[test]
fn a_blank_character_is_escaped_in_every_form() {
    for blank in ['\u{3164}', '\u{2800}', '\u{fe0f}', '\u{e0020}'] {
        let rows = [Row(std::vec![(
            "name",
            std::format!("a{blank}{blank}file")
        )])];
        let view = View {
            len: 1,
            pick: None,
            count: false,
        };
        let mut table = String::new();
        write_as(Form::Table, &rows, view, &mut table).unwrap();
        assert!(!table.contains(blank), "{table}");
        let mut json = String::new();
        write_as(Form::Json, &rows, view, &mut json).unwrap();
        assert!(!json.contains(blank), "{json}");
        if blank == '\u{e0020}' {
            assert!(json.contains("a\\udb40\\udc20\\udb40\\udc20file"), "{json}");
        }
    }
}
