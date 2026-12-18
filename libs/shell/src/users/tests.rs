extern crate std;

use std::string::{String, ToString};

use super::{MAX_NAME, Refused, ask, is_on_a_user, old_form, write_shown};
use crate::Account;

fn shown(text: &str) -> String {
    let mut out = String::new();
    write_shown(text, &mut out).unwrap();
    out
}

#[test]
fn each_line_on_a_user_names_its_step() {
    for (line, action) in [
        ("new user ana", Account::Create),
        ("new user ana recovery", Account::RenewRecovery),
        ("unlock user ana", Account::Unlock),
        ("unlock user ana recovery", Account::Recover),
        ("lock user ana", Account::Lock),
        ("set user ana password", Account::Password),
        ("rm user ana", Account::Remove),
        ("rm user ana --dry", Account::Remove),
    ] {
        let asked = ask(line).unwrap().unwrap();
        assert_eq!(
            (asked.request.action, asked.request.name),
            (action, "ana"),
            "{line}"
        );
        assert_eq!((asked.request.item, asked.request.text), ("", ""));
    }
    assert!(ask("rm user ana --dry").unwrap().unwrap().care.dry);
    assert!(ask("rm user ana --force").unwrap().unwrap().care.force);
}

#[test]
fn other_lines_are_left_to_the_rest_of_the_shell() {
    for line in [
        "",
        "user",
        "ls proc",
        "do /user/ana unlock",
        "get /user/ana/notes",
        "new users",
        "help user",
        "help user ana",
    ] {
        assert_eq!(ask(line), None, "{line}");
    }
}

#[test]
fn a_line_it_cannot_take_says_what_to_type() {
    for (line, refused) in [
        ("new user", Refused::Words),
        ("unlock user ana hunter2", Refused::Unknown),
        ("unlock user ana recovery hunter2", Refused::Words),
        ("lock user ana recovery", Refused::Unknown),
        ("set user ana", Refused::Unknown),
        ("rm user ana password", Refused::Unknown),
        (
            "set user ana password=hunter2",
            Refused::NotHere("field=value"),
        ),
        ("unlock user ana --json", Refused::NotHere("an --option")),
        ("lock user ana with /net", Refused::Grammar),
        ("lock user ana | count", Refused::NotHere("|")),
        ("rm user ana > a.txt", Refused::NotHere("> file")),
        ("stop user ana", Refused::NotBuilt),
        ("ls user", Refused::NotBuilt),
        ("lock user ana --dry", Refused::NotHere("--dry or --force")),
        (
            "unlock user ana --force",
            Refused::NotHere("--dry or --force"),
        ),
        ("lock user ana,hunter2", Refused::Name),
        ("lock user \"a b\"", Refused::Name),
        ("ls user ana \"a b", Refused::Grammar),
    ] {
        assert_eq!(ask(line), Some(Err(refused)), "{line}");
    }
}

#[test]
fn a_refusal_never_repeats_a_word_past_the_name() {
    for line in [
        "unlock user ana hunter2",
        "unlock user ana recovery hunter2",
        "set user ana password=hunter2",
        "set user ana hunter2 --json",
        "ls user ana \"hunter2",
        "lock user ana|hunter2",
        "lock user ana>hunter2",
        "unlock user ana\"hunter2",
        "lock user ana,hunter2",
        "unlock users ana hunter2",
        "unlock usr ana hunter2",
    ] {
        if let Some(Err(refused)) = ask(line) {
            assert!(
                !refused.to_string().contains("hunter2"),
                "{line}: {refused}"
            );
        }
        assert!(!shown(line).contains("hunter2"), "{line}: {}", shown(line));
    }
}

#[test]
fn only_the_verb_the_name_and_a_known_word_are_shown() {
    for (line, echo) in [
        ("unlock user ana", "unlock user ana"),
        ("set user ana password", "set user ana password"),
        ("new user ana recovery", "new user ana recovery"),
        ("unlock user ana hunter2", "unlock user ana"),
        ("unlock user password=hunter2", "unlock user"),
        ("rm user", "rm user"),
        ("rm user a\u{1b}b", "rm user"),
        ("unlock usr ana hunter2", "unlock usr ana"),
    ] {
        assert!(is_on_a_user(line));
        assert_eq!(shown(line), echo, "{line}");
    }
    for line in [
        "ls proc user",
        "set useful.txt text=a",
        "rm us/a",
        "get usb",
    ] {
        assert!(!is_on_a_user(line), "{line}");
    }
}

#[test]
fn the_first_spelling_gets_the_line_to_type_instead() {
    for (line, instead) in [
        ("do /user/ana create", "new user ana"),
        ("do /user/ana new-recovery", "new user ana recovery"),
        ("do /user/ana unlock", "unlock user ana"),
        ("do /user/ana recover", "unlock user ana recovery"),
        ("do /user/ana lock", "lock user ana"),
        ("do /user/ana password", "set user ana password"),
        ("do /user/ana remove", "rm user ana"),
    ] {
        assert_eq!(
            old_form(line).unwrap().to_string(),
            std::format!("note: type {instead}; the form with do goes away"),
        );
    }
    for line in [
        "do /user/ana",
        "do /user/ana hunter2",
        "do /user/ana/notes lock",
        "do /user/ unlock",
        "set /user/ana/a x",
    ] {
        assert_eq!(old_form(line), None, "{line}");
    }
    assert!(
        old_form("do /user/a\u{1b}b lock")
            .unwrap()
            .to_string()
            .contains("a\\u{1b}b")
    );
}

#[test]
fn names_are_held_to_their_limit() {
    let at_limit = "a".repeat(MAX_NAME);
    let line = std::format!("unlock user {at_limit}");
    assert_eq!(ask(&line).unwrap().unwrap().request.name, at_limit);
    let absurd = if cfg!(miri) { 10_000 } else { 1_000_000 };
    for len in [MAX_NAME + 1, 10 * MAX_NAME, absurd] {
        let line = std::format!("unlock user {}", "a".repeat(len));
        assert!(matches!(ask(&line), Some(Err(Refused::Name))), "{len}");
    }
    let many = std::format!("unlock user ana{}", " x".repeat(absurd / 100));
    assert!(matches!(ask(&many), Some(Err(_))));
}

#[test]
fn a_refusal_says_what_to_type() {
    for (refused, text) in [
        (
            Refused::Grammar,
            "this line on a user does not follow the grammar",
        ),
        (
            Refused::Words,
            "name the account, as in unlock user ana; a password is asked for afterwards",
        ),
        (Refused::NotHere("|"), "| does not go with a user"),
        (
            Refused::NotBuilt,
            "only new, unlock, lock, set and rm on a user are built",
        ),
        (
            Refused::Name,
            "a user's name has 1 to 32 letters, digits, -, _ and .",
        ),
    ] {
        assert_eq!(refused.to_string(), text);
    }
    assert!(
        Refused::Unknown
            .to_string()
            .starts_with("a user takes new, unlock")
    );
}
