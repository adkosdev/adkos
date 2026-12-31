extern crate std;

use std::string::{String, ToString};

use super::{Ask, Query, Refused, query};
use crate::Error;
use crate::grammar::{Kind, Line};

const PROC: &str = "id=7 handles=2\nid=8 handles=3\nid=9 handles=3\nid=10 handles=1\n";
const SYS: &str = "name=mem free=1048576\nname=time ticks=9\nname=cpu busy=3 idle=5\n";

fn parsed(line: &str) -> Line<'_> {
    Line::parse(line).unwrap_or_else(|error| panic!("{line}: {error}"))
}

fn asked(line: &str) -> Option<Result<Query<'_>, Refused<'_>>> {
    query(&parsed(line))
}

/// The path the line asks the kernel for.
fn path(line: &str) -> String {
    match asked(line) {
        Some(Ok(query)) => query.path().to_string(),
        other => panic!("{line}: {other:?}"),
    }
}

fn refused(line: &str) -> Refused<'_> {
    match asked(line) {
        Some(Err(error)) => error,
        other => panic!("{line}: {other:?}"),
    }
}

fn run(line: &str, records: &str) -> Result<String, Error> {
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
    assert_eq!(query.ask(), Ask::One);
    assert_eq!((query.name(), query.field()), (Some("mem"), Some("free")));
    assert_eq!(query.path().to_string(), "/sys/mem");
}

#[test]
fn other_lines_are_left_to_the_rest_of_the_shell() {
    for line in [
        "ls",
        "ls /proc",
        "ls net",
        "restart user ana",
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
        ("get sys", Refused::NoName(Kind::Sys)),
        ("get process", Refused::NoName(Kind::Proc)),
        ("ls sys mem free", Refused::Extra("free")),
        ("help sys mem free", Refused::Extra("free")),
        ("get sys mem free extra", Refused::Extra("extra")),
        ("get dev \"a/b\" x", Refused::Slash("a/b")),
        ("ls proc \"../sys\"", Refused::Slash("../sys")),
        ("ls proc id=7", Refused::NotHere("field=value")),
        ("help proc --json", Refused::NotHere("--json after help")),
        ("ls proc --all", Refused::NotHere("an --option")),
        (
            "ls proc --json --append > a.json",
            Refused::NotHere("--append with --json, whose file holds one array"),
        ),
        (
            "ls proc --dry",
            Refused::NotHere("--dry and --force only with > here"),
        ),
        (
            "get sys mem --force",
            Refused::NotHere("--dry and --force only with > here"),
        ),
        ("ls proc | stop", Refused::NotHere("a verb after |")),
        ("help proc | count", Refused::NotHere("| after help")),
        ("help proc > fields.txt", Refused::NotHere("> after help")),
    ] {
        assert_eq!(refused(line), error, "{line}");
    }
    assert_eq!(
        Refused::NoName(Kind::Sys).to_string(),
        "get sys needs a name; type ls sys to see them"
    );
}

#[test]
fn filters_run_over_the_kernels_records() {
    assert_eq!(
        run("ls proc", PROC).unwrap(),
        "id  handles\n7   2\n8   3\n9   3\n10  1\n"
    );
    assert_eq!(
        run("ls proc | where id > 7 | sort id desc | pick id", PROC).unwrap(),
        "id\n10\n9\n8\n"
    );
    assert_eq!(
        run("ls proc | where handles = 3 | count", PROC).unwrap(),
        "count=2\n"
    );
    assert_eq!(
        run("ls proc | last 1", PROC).unwrap(),
        "id  handles\n10  1\n"
    );
}

#[test]
fn get_with_a_field_shows_only_its_value() {
    assert_eq!(
        run("get sys mem free", "name=mem free=1048576").unwrap(),
        "1048576\n"
    );
    assert_eq!(
        run("get sys mem", "name=mem free=1048576").unwrap(),
        "name  free\nmem   1048576\n"
    );
    assert_eq!(
        run("get sys mem none", "name=mem free=1048576"),
        Err(Error::NoField)
    );
    assert_eq!(
        run("get proc 7 handles | pick id", "id=7 handles=2"),
        Err(Error::NoField)
    );
    assert_eq!(
        run("get proc 7 handles | count", "id=7 handles=2").unwrap(),
        "count=1\n"
    );
}

#[test]
fn json_gives_every_value_as_a_string() {
    assert_eq!(
        run("ls proc --json | where id > 8 | pick id", PROC).unwrap(),
        "[\n{\"id\":\"9\"},\n{\"id\":\"10\"}\n]\n"
    );
    assert_eq!(run("ls proc --json | where id > 99", PROC).unwrap(), "[]\n");
    assert_eq!(
        run("ls proc --json | count", PROC).unwrap(),
        "{\"count\":4}\n"
    );
    assert_eq!(
        run("get sys mem free --json", "name=mem free=1048576").unwrap(),
        "[\n\"1048576\"\n]\n"
    );
    assert_eq!(
        run("get proc 7 none --json", "id=7 handles=2"),
        Err(Error::NoField)
    );
    assert_eq!(
        run("get proc 7 --json", "id=7 handles=2").unwrap(),
        "[\n{\"id\":\"7\",\"handles\":\"2\"}\n]\n"
    );
    assert_eq!(run("get sys mem free --json", "").unwrap(), "[]\n");
}

#[test]
fn a_missing_field_writes_nothing() {
    let records = "name=mem free=1\nname=time ticks=9\n";
    assert_eq!(run("get sys x free", records), Err(Error::NoField));
    assert_eq!(run("get sys x free --json", records), Err(Error::NoField));
}

#[test]
fn json_escapes_what_would_break_it_and_keeps_each_name_once() {
    assert_eq!(
        run("ls dev --json", "name=a\"b\\c\u{1b} kind=x kind=y").unwrap(),
        "[\n{\"name\":\"a\\\"b\\\\c\\u001b\",\"kind\":\"x\"}\n]\n"
    );
    assert_eq!(
        run("ls dev --json | pick kind kind name", "name=a kind=x").unwrap(),
        "[\n{\"kind\":\"x\",\"name\":\"a\"}\n]\n"
    );
    assert_eq!(
        run("get dev a name --json", "name=\u{7f}\u{9f}\n").unwrap(),
        "[\n\"\\u007f\\u009f\"\n]\n"
    );
    assert_eq!(
        run("get dev a name --json", "name=a\u{2028}b\u{202e}c\u{2066}").unwrap(),
        "[\n\"a\\u2028b\\u202ec\\u2066\"\n]\n"
    );
    assert_eq!(
        run("get dev a name", "name=a\u{2029}b\u{200f}").unwrap(),
        "a\\u{2029}b\\u{200f}\n"
    );
}

#[test]
fn help_names_the_fields_of_the_first_record() {
    assert_eq!(run("help sys", SYS).unwrap(), "fields: name free\n");
    assert_eq!(run("help proc", "").unwrap(), "fields:\n");
}

#[test]
fn the_disks_are_listed_like_any_records() {
    let disks = "name=nvme0 size=512 serial=3456 own=yes model=A\n\
                 name=sata0 size=1024 serial=0001 own=no model=B_C\n";
    let on_disks = |line| matches!(asked(line), Some(Ok(query)) if query.on_disks());
    assert!(on_disks("ls disk") && !on_disks("ls dev") && !on_disks("ls /disk"));
    assert_eq!(
        run("ls disk | where own = no | pick name serial", disks).unwrap(),
        "name   serial\nsata0  0001\n"
    );
    for line in ["ls disk sata0", "get disk", "get disk sata0 serial"] {
        assert_eq!(
            refused(line).to_string(),
            "get, or a name, does not go with this command yet",
            "{line}"
        );
    }
}

#[test]
fn only_the_records_of_sys_may_tell_the_time() {
    let on_sys = |line| matches!(asked(line), Some(Ok(query)) if query.on_sys());
    assert!(on_sys("ls sys") && on_sys("get sys time now"));
    assert!(!on_sys("ls dev") && !on_sys("ls disk"));
}

#[test]
fn the_accounts_are_listed_like_any_records() {
    let users = "name=ana state=locked\nname=eva state=unlocked\n";
    let on_users = |line| matches!(asked(line), Some(Ok(query)) if query.on_users());
    assert!(on_users("ls user") && !on_users("ls disk") && !on_users("ls /user"));
    assert_eq!(
        run("ls user | where state = locked | pick name", users).unwrap(),
        "name\nana\n"
    );
    for line in ["ls user ana", "get user"] {
        assert_eq!(
            refused(line).to_string(),
            "get, or a name, does not go with this command yet",
            "{line}"
        );
    }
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
            Err(Error::TooManyRecords),
            "{many}"
        );
    }
    assert_eq!(run("ls proc", "id=1\n").unwrap(), "id\n1\n");
}

#[test]
fn typed_words_in_a_refusal_are_written_escaped() {
    assert_eq!(
        Refused::Slash("\u{1b}[2J/").to_string(),
        "\\u{1b}[2J/: a name below a kind holds no /"
    );
    assert!(
        Refused::Extra("\u{7}")
            .to_string()
            .starts_with("\\u{7} is one word")
    );
}

#[test]
fn an_answer_can_be_saved_to_a_file() {
    for (line, path, append) in [
        ("ls proc > procs.txt", "procs.txt", false),
        ("get sys mem free --append > /free", "/free", true),
        ("ls proc | where id > 7 > big.txt", "big.txt", false),
    ] {
        let Some(Ok(query)) = asked(line) else {
            panic!("{line} is no query");
        };
        let save = query
            .save()
            .unwrap_or_else(|| panic!("{line} saves nothing"));
        assert_eq!((save.path, save.append), (path, append), "{line}");
    }
    let Some(Ok(query)) = asked("ls proc") else {
        panic!("no query");
    };
    assert_eq!(query.save(), None);
}
