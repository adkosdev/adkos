extern crate std;

use std::string::ToString;
use std::vec::Vec;

use super::{Action, Compare, Error, Filter, Head, Kind, Line, Object, Own, Verb};

/// Every example line of docs/shell/ and its canonical form.
const EXAMPLES: &[(&str, &str)] = &[
    ("ls proc", "ls proc"),
    ("ls", "ls"),
    ("get sys mem free", "get sys mem free"),
    (
        "set net if eth0 addr=192.0.2.10/24",
        "set net if eth0 addr=192.0.2.10/24",
    ),
    ("new user ana", "new user ana"),
    ("rm old.log", "rm old.log"),
    ("mv a.txt b.txt", "mv a.txt b.txt"),
    ("cp web.conf web.conf.bak", "cp web.conf web.conf.bak"),
    ("cd /srv/www", "cd /srv/www"),
    (
        "run ./backup.ash with /srv/data",
        "run ./backup.ash with /srv/data",
    ),
    ("watch log web", "watch log web"),
    ("notes with todo.txt", "notes with todo.txt"),
    ("remote 192.0.2.10", "remote 192.0.2.10"),
    ("restart service web", "restart svc web"),
    ("stop proc 4242", "stop proc 4242"),
    ("install pkg nginx", "install pkg nginx"),
    ("install disk nvme0 --dry", "install disk nvme0 --dry"),
    ("update pkg", "update pkg"),
    ("rollback sys change=41", "rollback sys change=41"),
    ("erase disk usb1", "erase disk usb1"),
    ("unlock user ana", "unlock user ana"),
    ("ping 9.9.9.9", "ping net 9.9.9.9"),
    ("search editor", "search pkg editor"),
    ("rm *.log", "rm *.log"),
    (
        "ls /srv/logs | where age > 7d",
        "ls /srv/logs | where age > 7d",
    ),
    (
        "ls log | where time > 2026-12-01",
        "ls log | where time > 2026-12-01",
    ),
    (
        "ls proc | sort cpu desc | first 5",
        "ls proc | sort cpu desc | first 5",
    ),
    (
        "ls svc | where state = failed | pick name since",
        "ls svc | where state = failed | pick name since",
    ),
    (
        "ls log web | where age < 1h | last 50",
        "ls log web | where age < 1h | last 50",
    ),
    (
        "ls /srv --deep | where name like *.conf",
        "ls /srv --deep | where name like *.conf",
    ),
    (
        "watch proc | sort cpu desc | first 10",
        "watch proc | sort cpu desc | first 10",
    ),
    (
        "ls /srv/logs | where age > 7d | rm --dry",
        "ls /srv/logs | where age > 7d | rm --dry",
    ),
    (
        "ls svc | where state = failed | restart",
        "ls svc | where state = failed | restart",
    ),
    (
        "grep \"disk full\" /srv/logs --deep",
        "grep \"disk full\" /srv/logs --deep",
    ),
    ("edit web.conf", "edit web.conf"),
    ("help svc", "help svc"),
    ("disk", "disk"),
    (
        "new cap svc=web to=/srv/www rights=read",
        "new cap svc=web to=/srv/www rights=read",
    ),
    ("ls ./disk", "ls ./disk"),
    ("ls \"disk\"", "ls \"disk\""),
    ("ls proc --json > procs.json", "ls proc --json > procs.json"),
    (
        "ls log --json --append > \"my log\"",
        "ls log --json --append > \"my log\"",
    ),
    ("set \"notes.txt\" --keep", "set notes.txt --keep"),
];

#[test]
fn examples_parse_and_write_back_in_canonical_form() {
    for (line, canonical) in EXAMPLES {
        let parsed = Line::parse(line).unwrap_or_else(|error| panic!("{line}: {error}"));
        assert_eq!(parsed.to_string(), *canonical, "{line}");
        assert_eq!(Line::parse(canonical), Ok(parsed), "{line}");
    }
}

fn parse(line: &str) -> Line<'_> {
    Line::parse(line).unwrap_or_else(|error| panic!("{line}: {error}"))
}

#[test]
fn a_kind_word_is_a_system_object_and_a_quoted_one_a_file() {
    let line = parse("ls process 42");
    assert_eq!(line.head, Head::Verb(Verb::Ls));
    let Some(Object::System {
        kind: Kind::Proc,
        words,
    }) = line.object
    else {
        panic!("{line:?}");
    };
    assert_eq!(words.iter().collect::<Vec<_>>(), ["42"]);
    assert_eq!(
        parse("ls \"proc\"").object,
        Some(Object::File {
            path: "proc",
            pattern: false
        })
    );
}

#[test]
fn a_star_is_a_pattern_only_outside_quotes_in_a_file_name() {
    assert_eq!(
        parse("rm *.log").object,
        Some(Object::File {
            path: "*.log",
            pattern: true
        })
    );
    assert_eq!(
        parse("rm \"*.log\"").object,
        Some(Object::File {
            path: "*.log",
            pattern: false
        })
    );
    assert_eq!(Line::parse("stop proc 4*"), Err(Error::Pattern("4*")));
    assert_eq!(Line::parse("ping \"*\""), Err(Error::Pattern("\"*\"")));
}

#[test]
fn quotes_keep_spaces_in_one_word_or_one_value() {
    let line = parse("new log web text=\"disk full, again\"");
    assert_eq!(
        line.fields.iter().collect::<Vec<_>>(),
        [("text", "disk full, again")]
    );
    assert_eq!(
        parse("ls \"my files\"").object,
        Some(Object::File {
            path: "my files",
            pattern: false
        })
    );
    assert_eq!(
        parse("set proc 42 note=\"\"").fields.last(),
        Some(("note", ""))
    );
}

#[test]
fn with_lends_files_and_system_objects_split_by_commas() {
    let line = parse("run ./b.ash a b with svc web, /srv/data, \"my file\"");
    assert_eq!(line.arguments.iter().collect::<Vec<_>>(), ["a", "b"]);
    let lent: Vec<_> = line.lent.iter().collect();
    assert_eq!(lent.len(), 3);
    assert!(
        matches!(lent[0], Object::System { kind: Kind::Svc, words } if words.iter().eq(["web"]))
    );
    assert_eq!(
        lent[1],
        Object::File {
            path: "/srv/data",
            pattern: false
        }
    );
    assert_eq!(
        lent[2],
        Object::File {
            path: "my file",
            pattern: false
        }
    );
    assert_eq!(
        line.to_string(),
        "run ./b.ash a b with svc web, /srv/data, \"my file\""
    );
}

#[test]
fn filters_read_their_words() {
    let line = parse("ls proc | where mem >= 10M | sort mem | pick name mem | count");
    let filters: Vec<_> = line.filters.iter().collect();
    assert_eq!(
        filters[0],
        Filter::Where {
            field: "mem",
            compare: Compare::AtLeast,
            value: "10M"
        }
    );
    assert_eq!(
        filters[1],
        Filter::Sort {
            field: "mem",
            descending: false
        }
    );
    assert!(matches!(filters[2], Filter::Pick(fields) if fields.iter().eq(["name", "mem"])));
    assert_eq!(filters[3], Filter::Count);
    let line = parse("ls svc | where state = failed | restart --force > out");
    assert!(matches!(
        line.filters.last(),
        Some(Filter::Act { head: Head::Action(Action::Restart), options }) if options.has("force")
    ));
    assert_eq!(line.save.map(|save| save.path), Some("out"));
}

#[test]
fn a_greater_than_after_where_is_the_comparison_and_a_later_one_saves() {
    let line = parse("ls proc | where cpu > 5 > top.txt");
    assert_eq!(
        line.filters.last(),
        Some(Filter::Where {
            field: "cpu",
            compare: Compare::Greater,
            value: "5"
        })
    );
    assert_eq!(line.save.map(|save| save.path), Some("top.txt"));
}

#[test]
fn grep_takes_its_text_then_a_file() {
    let line = parse("grep proc ./notes");
    assert_eq!(line.head, Head::Own(Own::Grep));
    assert_eq!(line.word, Some("proc"));
    assert_eq!(
        line.object,
        Some(Object::File {
            path: "./notes",
            pattern: false
        })
    );
}

#[test]
fn bad_lines_say_what_to_type() {
    let cases: [(&str, Error<'_>); 42] = [
        ("", Error::Empty),
        ("   ", Error::Empty),
        ("| ls", Error::Unknown("|")),
        ("./clean.ash", Error::Unknown("./clean.ash")),
        ("\"ls\"", Error::Unknown("\"ls\"")),
        ("ls \"a", Error::OpenQuote),
        ("ls a\"b\"", Error::StrayQuote("a\"b\"")),
        ("ls \"a\"b", Error::StrayQuote("\"a\"b")),
        ("ls \"\"", Error::EmptyQuotes),
        ("ls a|b", Error::Glued("a|b")),
        ("ls a>b", Error::Glued("a>b")),
        (
            "kill 42",
            Error::Habit {
                typed: "kill",
                instead: "stop proc <id>",
            },
        ),
        ("ls --quiet", Error::UnknownOption("quiet")),
        ("ls a --keep", Error::NotHere("--keep")),
        ("ls a --append", Error::NotHere("--append")),
        ("ls a with b", Error::NotHere("with")),
        ("set proc 42 Prio=high", Error::BadField("Prio=high")),
        ("set proc 42 prio=", Error::BadField("prio=")),
        ("grep timeout=30 /srv", Error::Unquoted("timeout=30")),
        ("grep =", Error::Unquoted("=")),
        ("ls a --json b", Error::OutOfOrder("b")),
        (
            "set proc 42 --json prio=high",
            Error::OutOfOrder("prio=high"),
        ),
        ("notes with a --json", Error::OutOfOrder("--json")),
        ("notes with a=b", Error::OutOfOrder("a=b")),
        ("ls a b c", Error::Extra("c")),
        ("disk nvme0", Error::Extra("nvme0")),
        ("notes with a b", Error::Extra("b")),
        ("notes with a,b", Error::Extra("a,b")),
        ("restart web", Error::NoKind("restart")),
        ("restart", Error::NoKind("restart")),
        ("ping", Error::NoObject("ping")),
        ("rm", Error::NoObject("rm")),
        ("grep", Error::NoObject("grep")),
        ("notes with", Error::EmptyWith),
        ("notes with a,", Error::EmptyWith),
        ("ls >", Error::NoFile),
        ("ls > a b", Error::NotLast("b")),
        ("ls | rm | count", Error::NotLast("rm")),
        ("ls |", Error::BadFilter("|")),
        ("ls | where a", Error::BadFilter("where")),
        ("ls | sort a up", Error::Extra("up")),
        ("ls | first 0", Error::BadNumber("0")),
    ];
    for (line, error) in cases {
        assert_eq!(Line::parse(line), Err(error), "{line}");
        assert!(!error.to_string().is_empty());
    }
}

#[test]
fn more_bad_filters_and_limits() {
    for (line, error) in [
        ("ls | first +5", Error::BadNumber("+5")),
        ("ls | last 4294967296", Error::BadNumber("4294967296")),
        ("ls | pick", Error::BadFilter("pick")),
        ("ls | pick Name", Error::BadFilter("Name")),
        ("ls | where a ~ b", Error::BadFilter("~")),
        ("ls | sort", Error::BadFilter("sort")),
        ("ls | count 3", Error::Extra("3")),
        (
            "ls | ps",
            Error::Habit {
                typed: "ps",
                instead: "ls proc",
            },
        ),
        ("ls | notes", Error::BadFilter("notes")),
        ("ls | rm extra", Error::Extra("extra")),
        ("ls | set --keep --append", Error::NotHere("--append")),
        ("ls | rm --keep", Error::NotHere("--keep")),
        ("get sys a b c d e f g h i", Error::TooMany("i")),
        ("ls y > =\"u|search\"", Error::StrayQuote("=\"u|search\"")),
        ("ls | where a = b=\"c\"", Error::StrayQuote("b=\"c\"")),
    ] {
        assert_eq!(Line::parse(line), Err(error), "{line}");
    }
}

#[test]
fn written_back_lines_read_the_same() {
    for line in [
        "ls \"with\"",
        "ls \"--json\"",
        "ls \"a=b\"",
        "ls \"a,b\" c",
        "ls \"*\"",
        "notes \"--verbose\" \"x y\" with \"svc\", svc a b, *.log",
        "set proc 42 note=\"a=b\" text=\"x|y\"",
        "ls | where name = \">\" | where name has \"a b\" | where x = \"\"",
        "ls > \"with\"",
        "help restart",
        "run \"proc\" a",
        "grep \"a b\" \"proc\"",
        "notes with svc web , /a",
        "rm *.7lo,og*.7lg",
    ] {
        let parsed = parse(line);
        let written = parsed.to_string();
        assert_eq!(Line::parse(&written), Ok(parsed), "{line} -> {written}");
    }
}

#[test]
fn the_shells_own_words_never_start_a_program() {
    for word in [
        "where", "sort", "pick", "count", "first", "last", "params", "try", "else", "exit", "with",
        "cat",
    ] {
        let line = std::format!("{word} a");
        assert_eq!(Line::parse(&line), Err(Error::Reserved(word)), "{line}");
    }
}

#[test]
fn a_scheduled_script_lends_its_objects() {
    let line = parse(
        "new svc clean script=/srv/clean.ash every=1d at=03:00 dir=/srv/logs with /srv/logs, svc cache",
    );
    assert_eq!(line.lent.len(), 2);
    assert_eq!(Line::parse(&line.to_string()), Ok(line));
    assert_eq!(
        Line::parse("new user ana with /a"),
        Err(Error::NotHere("with"))
    );
    assert_eq!(Line::parse("new /a with /b"), Err(Error::NotHere("with")));
}

#[test]
fn a_bad_word_is_named_before_a_missing_object() {
    assert_eq!(Line::parse("rm \"a b"), Err(Error::OpenQuote));
    assert_eq!(Line::parse("restart a|b"), Err(Error::Glued("a|b")));
    assert_eq!(Line::parse("rm a\"b\""), Err(Error::StrayQuote("a\"b\"")));
}

#[test]
fn a_missing_kind_is_shown_with_one_the_action_takes() {
    for (action, example) in [
        ("lock", "lock user <name>"),
        ("install", "install pkg <name>"),
        ("erase", "erase disk <name>"),
        ("restart", "restart svc <name>"),
    ] {
        let message = Error::NoKind(action).to_string();
        assert!(message.contains(example), "{message}");
    }
}

#[test]
fn options_tell_whether_one_outside_a_list_is_set() {
    let options = Line::parse("rm a --dry --force").unwrap().options;
    assert!(!options.has_other_than(&["dry", "force"]));
    assert!(!options.has_other_than(&["force", "dry", "dry"]));
    assert!(options.has_other_than(&["dry"]));
    assert!(options.has_other_than(&[]));
    assert!(!Line::parse("rm a").unwrap().options.has_other_than(&[]));
}
