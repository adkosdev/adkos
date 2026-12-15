extern crate std;

use std::string::{String, ToString};

use super::{Refused, ask, is_on_a_user, old_form, write_shown};
use crate::Account;
use crate::danger::Level;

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
    assert_eq!(
        ask("rm user ana").unwrap().unwrap().level(),
        Level::Irreversible
    );
    assert_eq!(
        ask("lock user ana").unwrap().unwrap().level(),
        Level::Normal
    );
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
        ("stop user ana", Refused::Unknown),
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
    ] {
        let Some(Err(refused)) = ask(line) else {
            panic!("{line} ran");
        };
        assert!(
            !refused.to_string().contains("hunter2"),
            "{line}: {refused}"
        );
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
    ] {
        assert!(is_on_a_user(line));
        assert_eq!(shown(line), echo, "{line}");
    }
    assert!(!is_on_a_user("ls proc user"));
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
fn absurd_lines_are_refused_cleanly() {
    let long = "a".repeat(1_000_000);
    let line = std::format!("unlock user {long}");
    let asked = ask(&line).unwrap().unwrap();
    assert_eq!(asked.request.name.len(), 1_000_000);
    let many = std::format!("unlock user ana{}", " x".repeat(10_000));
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
    ] {
        assert_eq!(refused.to_string(), text);
    }
    assert!(
        Refused::Unknown
            .to_string()
            .starts_with("a user takes new, unlock")
    );
}
