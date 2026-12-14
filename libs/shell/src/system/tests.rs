extern crate std;

use std::string::{String, ToString};

use super::{Ask, Error, Query, old_form, query};
use crate::Error as Failure;
use crate::grammar::{Kind, Line};

const PROC: &str = "id=7 handles=2\nid=8 handles=3\nid=9 handles=3\nid=10 handles=1\n";
const SYS: &str = "name=mem free=1048576\nname=time ticks=9\nname=cpu busy=3 idle=5\n";

fn parsed(line: &str) -> Line<'_> {
    Line::parse(line).unwrap_or_else(|error| panic!("{line}: {error}"))
}

fn asked(line: &str) -> Option<Result<Query<'_>, Error<'_>>> {
    query(&parsed(line))
}

/// The path the line asks the kernel for.
fn path(line: &str) -> String {
    match asked(line) {
        Some(Ok(query)) => query.path().to_string(),
        other => panic!("{line}: {other:?}"),
    }
}

fn refused(line: &str) -> Error<'_> {
    match asked(line) {
        Some(Err(error)) => error,
        other => panic!("{line}: {other:?}"),
    }
}

fn run(line: &str, records: &str) -> Result<String, Failure> {
    let Some(Ok(query)) = asked(line) else {
        panic!("{line} is no query");
    };
    let mut out = String::new();
    query.answer(records, &mut out)?;
    Ok(out)
}

#[test]
fn each_kind_and_its_long_word_ask_the_kernel_for_its_branch() {
    for (line, expected) in [
        ("ls proc", "/proc"),
        ("ls process", "/proc"),
        ("ls sys", "/sys"),
        ("ls system", "/sys"),
        ("ls dev", "/dev"),
        ("ls device", "/dev"),
        ("ls sys mem", "/sys/mem"),
        ("get proc 7", "/proc/7"),
        ("get sys mem free", "/sys/mem"),
        ("get dev display width", "/dev/display"),
        ("get dev \"pci-00:1f.2\"", "/dev/pci-00:1f.2"),
        ("help dev", "/dev"),
        ("help sys mem", "/sys/mem"),
        ("ls proc | where id > 7 | sort id desc | pick id", "/proc"),
    ] {
        assert_eq!(path(line), expected, "{line}");
    }
}

#[test]
fn a_query_keeps_what_it_asks_for() {
    let Some(Ok(query)) = asked("get sys mem free") else {
        panic!("no query");
    };
    assert_eq!(query.ask, Ask::One);
    assert_eq!(query.kind, Kind::Sys);
    assert_eq!((query.name, query.field), (Some("mem"), Some("free")));
    assert!(query.filters.is_empty());
}

#[test]
fn other_lines_are_left_to_the_rest_of_the_shell() {
    for line in [
        "ls",
        "ls /proc",
        "ls disk",
        "ls net",
        "get user ana",
        "help",
        "help ls",
        "check sys",
        "restart sys",
        "rm proc 7",
        "watch proc",
        "proc",
        "notes",
    ] {
        assert_eq!(asked(line), None, "{line}");
    }
}

#[test]
fn a_line_the_kernel_cannot_answer_says_what_to_type() {
    for (line, error) in [
        ("get sys", Error::NoName(Kind::Sys)),
        ("get process", Error::NoName(Kind::Proc)),
        ("ls sys mem free", Error::Extra("free")),
        ("help sys mem free", Error::Extra("free")),
        ("get sys mem free extra", Error::Extra("extra")),
        ("get dev \"a/b\" x", Error::Slash("a/b")),
        ("ls proc \"../sys\"", Error::Slash("../sys")),
        ("ls proc id=7", Error::NotHere("field=value")),
        ("ls proc --json", Error::NotHere("an --option")),
        ("ls proc --all", Error::NotHere("an --option")),
        ("ls proc > list.txt", Error::NotHere("> file")),
        ("ls proc | stop", Error::NotHere("a verb after |")),
        ("help proc | count", Error::NotHere("| after help")),
    ] {
        assert_eq!(refused(line), error, "{line}");
    }
    assert_eq!(
        Error::NoName(Kind::Sys).to_string(),
        "get sys needs a name; type ls sys to see them"
    );
}

#[test]
fn filters_run_over_the_kernels_records() {
    assert_eq!(run("ls proc", PROC).unwrap(), PROC);
    assert_eq!(
        run("ls proc | where id > 7 | sort id desc | pick id", PROC).unwrap(),
        "id=10\nid=9\nid=8\n"
    );
    assert_eq!(
        run("ls proc | where handles = 3 | count", PROC).unwrap(),
        "count=2\n"
    );
    assert_eq!(run("ls proc | last 1", PROC).unwrap(), "id=10 handles=1\n");
}

#[test]
fn get_with_a_field_shows_only_its_value() {
    assert_eq!(
        run("get sys mem free", "name=mem free=1048576").unwrap(),
        "1048576\n"
    );
    assert_eq!(
        run("get sys mem", "name=mem free=1048576").unwrap(),
        "name=mem free=1048576\n"
    );
    assert_eq!(
        run("get sys mem none", "name=mem free=1048576"),
        Err(Failure::NoField)
    );
    assert_eq!(
        run("get proc 7 handles | pick id", "id=7 handles=2"),
        Err(Failure::NoField)
    );
    assert_eq!(
        run("get proc 7 handles | count", "id=7 handles=2").unwrap(),
        "count=1\n"
    );
}

#[test]
fn help_names_the_fields_of_the_first_record() {
    assert_eq!(run("help sys", SYS).unwrap(), "fields: name free\n");
    assert_eq!(run("help proc", "").unwrap(), "fields:\n");
}

#[test]
fn a_control_character_from_the_kernel_is_written_escaped() {
    assert_eq!(
        run("get dev x name", "name=x\u{1b}[2J kind=ports").unwrap(),
        "x\\u{1b}[2J\n"
    );
    assert_eq!(
        run("help dev", "na\u{7}me=x").unwrap(),
        "fields: na\\u{7}me\n"
    );
}

#[test]
fn more_records_than_the_shell_holds_are_refused() {
    let full = "id=1\n".repeat(crate::MAX_RECORDS);
    assert_eq!(
        run("ls proc | count", &full).unwrap(),
        std::format!("count={}\n", crate::MAX_RECORDS)
    );
    for many in [crate::MAX_RECORDS + 1, 10 * crate::MAX_RECORDS, 1_000_000] {
        let records = "id=1\n".repeat(many);
        assert_eq!(
            run("ls proc | count", &records),
            Err(Failure::TooManyRecords),
            "{many}"
        );
    }
    assert_eq!(run("ls proc", "id=1\n").unwrap(), "id=1\n");
}

#[test]
fn the_first_spelling_gets_the_line_to_type_instead() {
    for (line, instead) in [
        ("ls /proc", "ls proc"),
        ("ls /proc/", "ls proc"),
        (
            "ls /proc | where id > 7 | sort id desc",
            "ls proc | where id > 7 | sort id desc",
        ),
        ("get /sys/mem free", "get sys mem free"),
        ("  get /sys/mem   free  ", "get sys mem   free"),
        ("help /dev", "help dev"),
        ("get /dev/display width", "get dev display width"),
    ] {
        let written = old_form(line).map(|new| new.to_string());
        assert_eq!(written.as_deref(), Some(instead), "{line}");
        assert!(Line::parse(instead).is_ok(), "{instead}");
    }
    for line in [
        "ls proc",
        "ls /process",
        "ls /system",
        "ls /devices",
        "ls /net",
        "ls /file/proc",
        "rm /proc/9",
        "get /user/ana/notes",
        "ls",
        "",
    ] {
        assert_eq!(old_form(line), None, "{line}");
    }
}
