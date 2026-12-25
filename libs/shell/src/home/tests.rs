extern crate std;

use std::format;
use std::string::{String, ToString};

use super::*;
use crate::users::MAX_NAME;

fn shown(text: &str) -> String {
    let mut out = String::new();
    write_shown(text, &mut out).unwrap();
    out
}

#[test]
fn each_line_names_its_step_and_its_file() {
    let set = |text, keep| Action::Set { text, keep };
    for (line, action) in [
        ("get ~/notes", Action::Get),
        ("get \"~/notes\"", Action::Get),
        ("set ~/notes text=words", set("words", false)),
        ("set ~/notes text=\"two words\"", set("two words", false)),
        ("set ~/notes text=\"\" --keep", set("", true)),
        ("rm ~/notes", Action::Remove),
        ("rm ~/notes --force --dry", Action::Remove),
    ] {
        let asked = ask(line).unwrap().unwrap();
        assert_eq!((asked.action, asked.item), (action, "notes"), "{line}");
        assert_eq!(
            (asked.care.dry, asked.care.force),
            (line.contains("--dry"), line.contains("--force")),
            "{line}"
        );
    }
}

#[test]
fn other_lines_are_left_to_the_rest_of_the_shell() {
    for line in [
        "",
        "get",
        "ls ~",
        "shout ~/notes",
        "cp ~/notes a.txt",
        "get ./~notes",
        "get notes",
        "set notes text=~/a",
        "get --json",
    ] {
        assert_eq!(ask(line), None, "{line}");
    }
}

#[test]
fn a_line_it_cannot_take_says_what_to_type() {
    for (line, refused) in [
        ("get ~", Refused::Name),
        ("get ~/", Refused::Name),
        ("get ~ana/notes", Refused::Name),
        ("get ~/docs/a", Refused::Name),
        ("rm ~/*", Refused::Name),
        ("set ~notes text=hunter2", Refused::Name),
        ("get ~/notes more", Refused::Form),
        ("get ~/notes text=a", Refused::Form),
        ("rm ~/notes text=a", Refused::Form),
        ("new ~/notes text=a", Refused::Form),
        ("set ~/notes", Refused::Form),
        ("set ~/notes words", Refused::Form),
        ("set ~/notes size=1", Refused::Form),
        ("set ~/notes text=a text=b", Refused::Form),
        ("set --keep ~/notes text=a", Refused::Form),
        ("set ~/notes text=\"open", Refused::Form),
        ("rm ~/notes --keep", Refused::Form),
        ("get ~/notes --json", Refused::NotHere("an --option")),
        (
            "get ~/notes --dry",
            Refused::NotHere("--dry or --force after get"),
        ),
        ("get ~/notes | count", Refused::NotHere("|")),
        ("get ~/notes > a.txt", Refused::NotHere("> file")),
    ] {
        assert_eq!(ask(line), Some(Err(refused)), "{line}");
    }
    assert!(Refused::Form.to_string().contains("set ~/<name> text="));
    assert!(Refused::Name.to_string().contains("1 to 32 letters a to z"));
    assert_eq!(
        Refused::NotHere("|").to_string(),
        "| does not go with a file of the user"
    );
}

#[test]
fn a_text_is_neither_shown_nor_repeated() {
    for (line, echo) in [
        ("set ~/pin text=4321", "set ~/pin"),
        ("set ~/pin 4321", "set ~/pin"),
        ("set \"~/pin\" text=4321", "set ~/pin"),
        ("set --keep ~/pin text=4321", "set ~/pin"),
        ("set ~/pin text=\"4321", "set ~/pin"),
        ("set ~/pin=4321", "set ~"),
        ("set ~/pin\"4321", "set ~"),
        ("set ~pin text=4321", "set ~"),
        ("new ~/pin text=4321", "new ~/pin"),
        ("sett ~/pin text=4321", "sett ~/pin"),
        ("set text=4321 ~/pin", "set ~/pin"),
        ("set -keep ~/pin text=4321", "set ~/pin"),
        ("set keep ~/pin text=4321", "set ~/pin"),
        ("set keep \"~/pin\" text=4321", "set ~/pin"),
        ("~/pin text=4321", "~/pin"),
        ("text=4321 ~/pin", "~/pin"),
    ] {
        assert!(writes(line), "{line}");
        assert_eq!(shown(line), echo, "{line}");
        if let Some(Err(refused)) = ask(line) {
            assert!(!refused.to_string().contains("4321"), "{line}: {refused}");
        }
    }
    for line in [
        "get ~/pin",
        "rm ~/pin",
        "cp ~/pin a",
        "run shout with ~/pin",
        "shout with ~/pin",
        "set a text=~",
        "set a text=\"see ~/pin\"",
        "set",
    ] {
        assert!(!writes(line), "{line}");
    }
}

#[test]
fn a_text_after_a_misplaced_name_is_not_shown() {
    for line in [
        "set~/pin text=4321",
        "set:~/pin text=4321",
        "set sys ~/pin text=4321",
        "run set ~/pin text=4321",
        "run set~/pin \"text=4321\"",
    ] {
        assert!(!crate::Echo(line).to_string().contains("4321"), "{line}");
    }
    for line in [
        "grep \"text=\" ~/a",
        "set a text=\"see ~/pin\"",
        "set backup~ text=hello",
        "shout with ~/pin",
    ] {
        assert_eq!(crate::Echo(line).to_string(), line);
    }
}

#[test]
fn names_are_held_to_their_limit() {
    let at_limit = "a".repeat(MAX_NAME);
    assert_eq!(item(&format!("~/{at_limit}")), Some(at_limit.as_str()));
    let absurd = if cfg!(miri) { 10_000 } else { 1_000_000 };
    for len in [MAX_NAME + 1, 10 * MAX_NAME, absurd] {
        let line = format!("get ~/{}", "a".repeat(len));
        assert_eq!(ask(&line), Some(Err(Refused::Name)), "{len}");
    }
}
