extern crate std;

use std::string::{String, ToString};

use super::{DISKS, FILES, Help, OTHERS, QUERIES, Refused, Step, USERS, ask, forms};
use crate::danger::Level;
use crate::grammar::Line;

fn asked(line: &str) -> Option<Result<Help, Refused>> {
    ask(&Line::parse(line).unwrap_or_else(|error| panic!("{line}: {error}")))
}

#[test]
fn help_alone_and_on_a_kind_without_records_is_answered_here() {
    assert_eq!(asked("help"), Some(Ok(Help::All)));
    assert_eq!(asked("help user"), Some(Ok(Help::Users)));
    assert_eq!(asked("help disk"), Some(Ok(Help::Disks)));
    for line in [
        "help proc",
        "help sys mem",
        "help dev",
        "help /srv",
        "help notes.txt",
        "ls",
        "rm user ana",
    ] {
        assert_eq!(asked(line), None, "{line}");
    }
}

#[test]
fn help_with_anything_more_is_refused() {
    for line in [
        "help user ana",
        "help --json",
        "help user --dry",
        "help | count",
        "help > help.txt",
        "help svc",
        "help disk nvme0",
    ] {
        assert_eq!(asked(line), Some(Err(Refused)), "{line}");
    }
    assert_eq!(
        Refused.to_string(),
        "help takes nothing more, or one of user, disk, proc, sys, dev or a path: help user"
    );
}

#[test]
fn every_step_is_shown_with_its_level() {
    let shown = |help: Help, steps: &[Step]| {
        let text: String = help.to_string();
        for step in steps {
            let line = std::format!(
                "  {}: {} ({}{})\n",
                step.form,
                step.does,
                step.level,
                step.when
            );
            assert!(text.contains(&line), "{line}");
        }
    };
    shown(Help::All, &FILES);
    shown(Help::All, &QUERIES);
    shown(Help::All, &OTHERS);
    shown(Help::Users, &USERS);
    shown(Help::Disks, &DISKS);
    assert!(Help::All.to_string().contains("--force does not skip"));
}

#[test]
fn removing_is_destructive_on_a_file_and_irreversible_on_a_user() {
    let level = |steps: &[Step], form: &str| {
        steps
            .iter()
            .find(|step| step.form == form)
            .map(|step| step.level)
    };
    assert_eq!(level(&FILES, "rm <path>"), Some(Level::Destructive));
    assert_eq!(level(&USERS, "rm user <name>"), Some(Level::Irreversible));
    assert_eq!(
        level(&DISKS, "install disk <name> [--dry] [--no-iommu]"),
        Some(Level::Irreversible)
    );
    assert_eq!(level(&FILES, "ls [path]"), Some(Level::Normal));
    let all = Help::All.to_string();
    assert!(all.contains("  cp <from> <to>: copies a file, or what a * pattern matches (destructive when it replaces a file)\n"));
    assert!(
        all.contains("  rm /user/<name>/<item>: erases an item; does not ask yet (destructive)\n")
    );
}

#[test]
fn the_levels_read_as_words() {
    assert_eq!(Level::Normal.to_string(), "normal");
    assert_eq!(Level::Destructive.to_string(), "destructive");
    assert_eq!(Level::Irreversible.to_string(), "irreversible");
}

#[test]
fn a_line_off_its_form_is_shown_every_form_of_its_kind() {
    let found = |part| forms(part).collect::<std::vec::Vec<_>>();
    assert_eq!(
        found("run "),
        ["run <program> [number] [memory <MiB>] [with <path>]"]
    );
    assert_eq!(
        found("/net/dns"),
        ["get /net/dns/<name>", "set /net/dns <address>:<port>"]
    );
    assert_eq!(
        found("install disk"),
        ["install disk <name> [--dry] [--no-iommu]"]
    );
    assert_eq!(found("/user/").len(), 4);
    assert!(found("/net/tcp/")[0].starts_with("do /net/tcp/"));
}
