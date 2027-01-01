extern crate std;

use std::string::{String, ToString};

use super::{Echo, Error};

#[test]
fn the_echo_of_a_line_hides_what_may_be_a_secret() {
    for (line, shown) in [
        ("unlock user ana hunter2", "unlock user ana"),
        ("set ~/pin text=4321", "set ~/pin"),
        ("set disk password", "set disk password"),
        ("set disk password hunter2", "set disk password"),
        ("change disk password hunter2", "change disk password"),
        ("disk password hunter2", "disk password"),
        ("set password hunter2", "set password"),
        ("set password disk hunter2", "set password disk"),
        ("set disk-password hunter2", "set"),
        ("new disk recovery hunter2", "new disk recovery"),
        ("new recovery 1111-2222", "new recovery"),
        ("new recovery disk 1111", "new recovery disk"),
        ("new disk-recovery 1111-2222", "new"),
        ("help disk password", "help disk password"),
        ("help disk password hunter2", "help disk password"),
        ("get password", "get password"),
        ("cp password copy", "cp password copy"),
        (" new  disk hunter2 password", "new disk"),
        ("set disk \"hunter2 ~/pin text=1", "set disk"),
        ("ls disk | count", "ls disk | count"),
        (
            "set notes.txt text=\"see ~/pin\"",
            "set notes.txt text=\"see ~/pin\"",
        ),
        ("get ~/pin", "get ~/pin"),
        ("ls proc | count", "ls proc | count"),
    ] {
        assert_eq!(Echo(line).to_string(), shown);
    }
}

#[test]
fn the_words_of_a_key_typed_as_a_command_are_not_echoed() {
    let key = [
        "zoo absolute Exit",
        "1. zoo 2. absolute 3. exit",
        "abso zoo exit,",
    ];
    for three in key {
        let line = |times| alloc::vec![three; times].join(" ");
        for times in [4, 8] {
            assert_eq!(Echo(&line(times)).to_string(), "(words hidden)");
        }
        assert_eq!(Echo(&line(3)).to_string(), line(3));
        for sign in ["| count", "> copy", "text=1", "\"", "/notes"] {
            let line = alloc::format!("{} {sign}", line(4));
            assert_eq!(Echo(&line).to_string(), line);
        }
    }
    for word in ["ab", "absolutes"] {
        let line = alloc::vec![word; 24].join(" ");
        assert_eq!(Echo(&line).to_string(), line);
    }
}

#[test]
fn show_runs_the_filters_and_escapes_the_records() {
    let shown = |records: &str, line: &str| {
        let parsed = crate::grammar::Line::parse(line).unwrap();
        let mut out = String::new();
        super::show(
            &mut records.lines().collect::<std::vec::Vec<_>>(),
            parsed.filters.iter(),
            super::records::Form::of(parsed.options),
            &mut out,
        )
        .map(|()| out)
    };
    let dir =
        "name=a kind=file size=10\nname=b kind=dir size=0\nname=c\u{1b}[2J kind=file size=2\n";
    assert_eq!(
        shown(dir, "ls | where kind = file | pick name").unwrap(),
        "name\na\nc\\u{1b}[2J\n"
    );
    assert_eq!(shown(dir, "ls | count").unwrap(), "count=3\n");
    assert_eq!(
        shown(dir, "ls *.x --json | where kind = file | pick name").unwrap(),
        "[\n{\"name\":\"a\"},\n{\"name\":\"c\\u001b[2J\"}\n]\n"
    );
    assert_eq!(shown(dir, "ls | count | first 1"), Err(Error::BadFilter));
}

#[test]
fn a_files_text_keeps_its_lines_but_not_its_control_characters() {
    let written = |text: &str| {
        let mut out = String::new();
        super::write_text(text, &mut out).unwrap();
        out
    };
    assert_eq!(written("hola\nadkos"), "hola\nadkos\n");
    assert_eq!(written("hola adkos"), "hola adkos\n");
    assert_eq!(written("a\rb\n\n"), "a\\u{d}b\n\n");
    assert_eq!(written("\u{1b}[2J\u{7}"), "\\u{1b}[2J\\u{7}\n");
    assert_eq!(written(""), "");
}

#[test]
fn a_name_is_one_line_whatever_it_holds() {
    let name = super::Escaped("/logs/a\nb\u{1b}[2J.log").to_string();
    assert_eq!(name, "/logs/a\\u{a}b\\u{1b}[2J.log");
}

#[test]
fn every_error_says_what_to_do_in_words() {
    let all = [
        Error::BadFilter,
        Error::TooManyRecords,
        Error::NoField,
        Error::Output,
    ];
    let texts: std::vec::Vec<String> = all.iter().map(ToString::to_string).collect();
    for (index, text) in texts.iter().enumerate() {
        assert!(!texts[..index].contains(text), "{text} is said twice");
        assert!(text.is_ascii() && !text.contains('\n'), "{text}");
    }
}
