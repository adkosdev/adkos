extern crate std;

use std::string::{String, ToString};
use std::vec::Vec;

use crate::records::Form;

use super::{Action, MAX_PATH, Place, Refused, Request, ask, old_form, request};
use crate::grammar::{Compare, Filter, Line, Verb};

fn place(path: &str) -> Place {
    Place::root()
        .join(path)
        .unwrap_or_else(|error| panic!("{path}: {error}"))
}

fn asked<'a>(line: &'a str, here: &str) -> Option<Result<Request<'a>, Refused<'a>>> {
    let parsed = Line::parse(line).unwrap_or_else(|error| panic!("{line}: {error}"));
    request(&parsed, &place(here))
}

fn ran<'a>(line: &'a str, here: &str) -> Request<'a> {
    match asked(line, here) {
        Some(Ok(request)) => request,
        other => panic!("{line}: {other:?}"),
    }
}

fn refused<'a>(line: &'a str, here: &str) -> Refused<'a> {
    match asked(line, here) {
        Some(Err(error)) => error,
        other => panic!("{line}: {other:?}"),
    }
}

#[test]
fn paths_resolve_from_the_root_or_from_here() {
    for (here, path, expected) in [
        ("/", "notes", "/notes"),
        ("/srv/www", "web.conf", "/srv/www/web.conf"),
        ("/srv/www", "/etc", "/etc"),
        ("/srv/www", "..", "/srv"),
        ("/srv/www", "../..", "/"),
        ("/srv/www", "../../../..", "/"),
        ("/", "..", "/"),
        ("/srv", "./a//b/./c/", "/srv/a/b/c"),
        ("/srv", "a/../b", "/srv/b"),
        ("/", "/", "/"),
        ("/", "//", "/"),
        ("/a", "...", "/a/..."),
        ("/", "a b", "/a b"),
    ] {
        assert_eq!(
            place(here).join(path).unwrap().as_str(),
            expected,
            "{here} {path}"
        );
    }
}

#[test]
fn a_path_longer_than_the_service_takes_is_refused() {
    let at_limit = std::format!("/{}", "a".repeat(MAX_PATH - 1));
    assert_eq!(Place::root().join(&at_limit).unwrap().as_str(), at_limit);
    for len in [MAX_PATH, 10 * MAX_PATH, 1_000_000] {
        let path = "a".repeat(len);
        assert_eq!(
            Place::root().join(&path),
            Err(Refused::TooLong(&path)),
            "{len}"
        );
    }
    let deep = "a/".repeat(MAX_PATH);
    assert!(Place::root().join(&deep).is_err());
    let back = std::format!("{}{}", "a/".repeat(200), "../".repeat(200));
    assert_eq!(Place::root().join(&back).unwrap().as_str(), "/");
}

/// What `line` does, from `/srv`, and the place it acts on.
fn done(line: &str) -> (Action<'_>, String) {
    let request = ran(line, "/srv");
    assert_eq!(request.to, request.at, "{line}");
    (request.action, request.at.to_string())
}

#[test]
fn each_verb_on_a_file_names_whole_paths() {
    let created = |directory, text| Action::Create { directory, text };
    for (line, action, at) in [
        ("ls", Action::List, "/srv"),
        ("ls | where size > 10K | pick name", Action::List, "/srv"),
        ("get web.conf", Action::Read, "/srv/web.conf"),
        ("cd www", Action::Enter, "/srv/www"),
        ("cd", Action::Enter, "/"),
        ("cd ..", Action::Enter, "/"),
        ("new notes kind=dir", created(true, ""), "/srv/notes"),
        ("new a.txt", created(false, ""), "/srv/a.txt"),
        (
            "new a.txt text=\"hola adkos\"",
            created(false, "hola adkos"),
            "/srv/a.txt",
        ),
        (
            "set a.txt text=hola",
            Action::Write { text: "hola" },
            "/srv/a.txt",
        ),
        ("rm \"a b.txt\"", Action::Remove, "/srv/a b.txt"),
        ("rm ./proc", Action::Remove, "/srv/proc"),
    ] {
        assert_eq!(done(line), (action, String::from(at)), "{line}");
    }
    let copied = ran("cp web.conf web.conf.bak", "/srv");
    assert_eq!(copied.action, Action::Copy);
    assert_eq!(copied.to, place("/srv/web.conf.bak"));
    for (line, path, append) in [
        ("ls > list.txt", "list.txt", false),
        ("get a.txt --append > /all.txt", "/all.txt", true),
        ("ls | where size > 10K > big", "big", false),
    ] {
        let save = ran(line, "/srv").save.unwrap_or_else(|| panic!("{line}"));
        assert_eq!((save.path, save.append), (path, append), "{line}");
    }
    assert_eq!(ran("ls", "/srv").save, None);
    assert_eq!(ran("ls", "/srv").form, Form::Fields);
    for line in [
        "ls --json",
        "ls *.log --json > list.json",
        "ls a --json | count",
    ] {
        assert_eq!(ran(line, "/srv").form, Form::Json, "{line}");
    }
    let moved = ran("mv a.txt ../b.txt", "/srv");
    assert_eq!(moved.action, Action::Move);
    assert_eq!(moved.at, place("/srv/a.txt"));
    assert_eq!(moved.to, place("/b.txt"));
}

#[test]
fn other_lines_are_left_to_the_rest_of_the_shell() {
    for line in [
        "ls proc",
        "get sys mem",
        "ls disk",
        "ls /file",
        "ls /file/notes",
        "rm /file/notes",
        "set /file/a.txt",
        "get /user/ana/notes",
        "ls /net",
        "ls /proc",
        "get /sys/mem free",
        "help /dev",
        "run /bin/hello",
        "watch a.txt",
        "notes",
        "help a.txt",
        "start svc web",
        "new user ana",
    ] {
        assert_eq!(asked(line, "/"), None, "{line}");
    }
    assert!(asked("ls /files", "/").is_some());
    assert!(asked("ls /filex/a", "/").is_some());
}

#[test]
fn a_line_files_cannot_take_says_what_to_type() {
    for (line, error) in [
        ("rm /", Refused::Root),
        ("rm ..", Refused::Root),
        ("mv / a", Refused::Root),
        ("mv a.txt", Refused::NoTarget(Verb::Mv)),
        ("cp a.txt", Refused::NoTarget(Verb::Cp)),
        ("rm a > b", Refused::NotHere("> after this verb")),
        ("cd a > b", Refused::NotHere("> after this verb")),
        ("ls a --deep > b", Refused::NotHere("an --option")),
        ("set a.txt", Refused::NoText),
        ("get *.log", Refused::OneFile("*.log")),
        ("cd lo*", Refused::OneFile("lo*")),
        ("new *.txt", Refused::OneFile("*.txt")),
        ("set *.txt text=a", Refused::OneFile("*.txt")),
        ("rm logs*/a.log", Refused::Pattern("logs*/a.log")),
        ("rm logs/*/", Refused::Pattern("logs/*/")),
        ("cp a.txt *.bak", Refused::OneFile("*.bak")),
        ("mv a.txt \"*\"", Refused::OneFile("*")),
        ("ls > *.log", Refused::OneFile("*.log")),
        (
            "ls *.log | sort name | first 1 | last 1 | count | sort name | first 1 | last 1 | count",
            Refused::TooManyFilters,
        ),
        ("ls ~", Refused::Home),
        ("get ~/notes", Refused::Home),
        ("mv a ~/b", Refused::Home),
        ("get a.txt extra", Refused::Extra("extra")),
        ("rm a.txt b.txt", Refused::Extra("b.txt")),
        ("ls a --deep", Refused::NotHere("an --option")),
        ("rm a --json", Refused::NotHere("--json")),
        (
            "ls --json --append > a.json",
            Refused::NotHere("--append with --json, whose file holds one array"),
        ),
        ("ls --all", Refused::NotHere("an --option")),
        (
            "ls a --dry",
            Refused::NotHere("--dry or --force after this verb"),
        ),
        (
            "get a --force",
            Refused::NotHere("--dry or --force after this verb"),
        ),
        (
            "cd a --dry",
            Refused::NotHere("--dry or --force after this verb"),
        ),
        ("get a.txt | count", Refused::NotHere("| after this verb")),
        ("ls | rm", Refused::NotHere("a verb after |")),
        ("rm a size=1", Refused::NotHere("field=value")),
        ("new a kind=file", Refused::BadField("kind")),
        ("new a kind=dir text=x", Refused::BadField("text")),
        ("new a text=x kind=dir", Refused::BadField("kind")),
        ("set a text=x text=y", Refused::BadField("text")),
        ("new a text=\"\" text=y", Refused::BadField("text")),
        ("new a kind=dir kind=dir", Refused::BadField("kind")),
        ("set a size=1", Refused::BadField("size")),
    ] {
        assert_eq!(refused(line, "/"), error, "{line}");
    }
}

#[test]
fn a_refusal_writes_typed_words_escaped() {
    assert_eq!(
        Refused::Extra("\u{1b}[2J").to_string(),
        "\\u{1b}[2J is one word too many; type help"
    );
    assert!(
        Refused::TooLong("\u{7}")
            .to_string()
            .starts_with("the path \\u{7} is")
    );
    assert_eq!(
        Refused::NoTarget(Verb::Cp).to_string(),
        "cp needs where to: cp <from> <to>"
    );
    assert!(Refused::NoTarget(Verb::Mv).to_string().starts_with("mv "));
}

#[test]
fn a_place_writes_itself_as_its_path() {
    let srv = place("/srv/www");
    assert_eq!(srv.to_string(), "/srv/www");
    assert_eq!(std::format!("{srv:?}"), "\"/srv/www\"");
    assert_eq!(Place::default(), Place::root());
    assert!(!srv.is_root());
    let mut name = String::from("/");
    name.push('ñ');
    assert_eq!(place(&name).as_str(), "/ñ");
}

#[test]
fn places_are_equal_when_their_paths_are() {
    assert_ne!(place("/a"), place("/b"));
    assert_ne!(place("/a"), place("/a/b"));
    assert_eq!(place("/ab/cd").join("..").unwrap(), place("/ab"));
}

#[test]
fn the_first_spelling_gets_the_line_to_type_instead() {
    for (line, instead) in [
        ("ls /file", "ls /"),
        ("ls /file/notes", "ls /notes"),
        ("get /file/notes/a.txt", "get /notes/a.txt"),
        ("rm /file/notes", "rm /notes"),
        ("new /file/more dir", "new /more kind=dir"),
        ("new /file/a.txt", "new /a.txt"),
        ("mv /file/a /file/b/c", "mv /a /b/c"),
        (
            "set /file/notes/a.txt hola adkos",
            "set /notes/a.txt text=\"hola adkos\"",
        ),
        (
            "  set   /file/a.txt two  spaces",
            "set /a.txt text=\"two  spaces\"",
        ),
        ("set /file/a.txt  lead", "set /a.txt text=\" lead\""),
        ("set /file/a.txt", "set /a.txt text=\"\""),
    ] {
        let written = old_form(line).map(|new| new.to_string());
        assert_eq!(written.as_deref(), Some(instead), "{line}");
        assert!(Line::parse(instead).is_ok(), "{instead}");
    }
    for line in [
        "ls /files",
        "ls notes",
        "ls /file/a b",
        "new /file/a file",
        "mv /file/a /b",
        "mv /file/a",
        "set /file/a.txt \"quoted\"",
        "cp /file/a /file/b",
        "ls",
        "",
    ] {
        assert_eq!(old_form(line), None, "{line}");
    }
    assert_eq!(
        old_form("set /file/a.txt \u{1b}[2J").map(|new| new.to_string()),
        Some(String::from("set /a.txt text=\"\\u{1b}[2J\""))
    );
}

#[test]
fn a_line_on_a_file_the_grammar_refuses_never_reaches_the_first_spelling() {
    let filters = " | first 1".repeat(crate::grammar::MAX_FILTERS + 1);
    for line in [
        std::format!("ls notes{filters}"),
        String::from("ls | bogus"),
        String::from("get \"open"),
        String::from("rm a b c d"),
        String::from("set a.txt text=\"x"),
        String::from("cd a|b"),
    ] {
        let asked = ask(&line, &Place::root()).map(|asked| asked.map(|request| request.action));
        assert!(
            matches!(asked, Some(Err(Refused::Grammar(_) | Refused::Extra(_)))),
            "{line}: {asked:?}"
        );
    }
    for line in [
        "ls /file | bogus",
        "ls disk | bogus",
        "ls process | bogus",
        "get /user/ana/notes extra",
        "do /user/ana lock",
        "run hello",
        "check sys",
        "frob a",
    ] {
        assert!(ask(line, &Place::root()).is_none(), "{line}");
    }
}

#[test]
fn a_place_knows_its_name_and_its_parent() {
    for (path, name, parent) in [
        ("/", "", "/"),
        ("/a", "a", "/"),
        ("/srv/www/web.conf", "web.conf", "/srv/www"),
    ] {
        let at = place(path);
        assert_eq!((at.name(), at.parent().as_str()), (name, parent), "{path}");
    }
}

#[test]
fn a_pattern_names_a_directory_and_the_names_it_matches() {
    for (line, here, at, pattern) in [
        ("rm *.log", "/srv", "/srv", "*.log"),
        ("rm logs/*.log", "/srv", "/srv/logs", "*.log"),
        ("rm /*", "/srv", "/", "*"),
        ("mv ../a* /b", "/srv/x", "/srv", "a*"),
        ("cp *.conf /backup", "/etc", "/etc", "*.conf"),
    ] {
        let asked = ran(line, here);
        assert_eq!(
            (asked.at.as_str(), asked.pattern),
            (at, Some(pattern)),
            "{line}"
        );
    }
    let asked = ran("rm *.log", "/");
    assert!(asked.matches("a.log") && asked.matches(".log"));
    assert!(!asked.matches("a.log.gz") && !asked.matches("a.txt"));
    assert!(!ran("rm a.log", "/").matches("a.log"));
    assert_eq!(
        asked.on("a.log").map(|one| (one.at, one.pattern)),
        Some((place("/a.log"), None))
    );
    for name in ["", ".", "..", "a/b", "../x"] {
        assert_eq!(asked.on(name), None, "{name:?}");
    }
    let long = "a".repeat(MAX_PATH);
    assert_eq!(asked.on(&long), None);
}

#[test]
fn ls_with_a_pattern_filters_by_name_first() {
    let asked = ran("ls logs/*.log | count", "/");
    assert_eq!((asked.at.as_str(), asked.pattern), ("/logs", None));
    let filters: Vec<_> = asked.filters.iter().collect();
    assert_eq!(
        filters,
        [
            Filter::Where {
                field: "name",
                compare: Compare::Like,
                value: "*.log"
            },
            Filter::Count
        ]
    );
}

#[test]
fn a_pattern_matches_in_linear_time_at_absurd_sizes() {
    let asked = ran("rm *a*b*", "/");
    let name = "a".repeat(1_000_000);
    assert!(!asked.matches(&name));
    let mut both = name.clone();
    both.push('b');
    assert!(asked.matches(&both));
}

#[test]
fn a_step_that_changes_something_takes_dry_and_force() {
    for (line, dry, force) in [
        ("rm a --force", false, true),
        ("rm *.log --dry", true, false),
        ("mv a b --dry --force", true, true),
        ("cp a b --force", false, true),
        ("new a --dry", true, false),
        ("set a text=x --dry", true, false),
        ("ls --force > a", false, true),
        ("get a --dry > b", true, false),
        ("rm a", false, false),
    ] {
        let care = ran(line, "/").care;
        assert_eq!((care.dry, care.force), (dry, force), "{line}");
    }
}
