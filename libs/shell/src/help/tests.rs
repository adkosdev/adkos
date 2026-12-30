extern crate std;

use std::string::{String, ToString};

use adkos_hid::Layout;

use super::{DISKS, FILES, HOME, Help, NET, OTHERS, QUERIES, Refused, Step, USERS, ask};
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
    assert_eq!(asked("help net"), Some(Ok(Help::Net)));
    for line in ["help /srv", "help notes.txt", "help ~/note"] {
        assert_eq!(asked(line), Some(Ok(Help::Files)), "{line}");
    }
    for (line, help) in [
        ("help ping", Help::Verb("ping")),
        ("help run", Help::Verb("run")),
        ("help get", Help::Verb("get")),
        ("disk", Help::Disks),
        ("network", Help::Net),
        ("proc", Help::Records),
        ("system", Help::Records),
        ("dev", Help::Records),
    ] {
        assert_eq!(asked(line), Some(Ok(help)), "{line}");
    }
    for line in [
        "help proc",
        "help sys mem",
        "help dev",
        "svc",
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
        "help net dns",
        "help restart",
        "help ping --json",
    ] {
        assert_eq!(asked(line), Some(Err(Refused)), "{line}");
    }
    assert_eq!(
        Refused.to_string(),
        "help takes nothing more, or a verb of a step that is built, one of user, disk, net, proc, sys and dev, or a path: help ping"
    );
}

#[test]
fn help_on_a_verb_shows_every_step_it_starts_and_no_other() {
    let shown = |verb| {
        let text = Help::Verb(verb).to_string();
        text.lines().map(String::from).collect::<std::vec::Vec<_>>()
    };
    assert_eq!(
        shown("ping"),
        [std::format!("  {}: {} (normal)", NET[2].form, NET[2].does)]
    );
    let rm = shown("rm");
    assert_eq!(rm.len(), 3);
    assert!(rm.iter().all(|line| line.starts_with("  rm ")), "{rm:?}");
    assert!(shown("run")[0].starts_with("  [run] <program>"));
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
    shown(Help::Files, &FILES);
    shown(Help::Files, &HOME);
    shown(Help::Records, &QUERIES);
    shown(Help::Net, &NET);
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
        level(
            &DISKS,
            "install disk <name> [mode=no-iommu|unproven-tpm] [--dry]"
        ),
        Some(Level::Irreversible)
    );
    assert_eq!(
        level(&DISKS, "erase disk <name> [--dry]"),
        Some(Level::Irreversible)
    );
    assert_eq!(level(&FILES, "ls [path] [--deep]"), Some(Level::Normal));
    let all = Help::All.to_string();
    assert!(all.contains("  cp <from> <to>: copies a file, or what a * pattern matches (destructive when it replaces a file)\n"));
    assert!(all.contains("  rm ~/<name>: erases it (destructive)\n"));
}

#[test]
fn the_levels_read_as_words() {
    assert_eq!(Level::Normal.to_string(), "normal");
    assert_eq!(Level::Destructive.to_string(), "destructive");
    assert_eq!(Level::Irreversible.to_string(), "irreversible");
}

#[test]
fn every_keyboard_layout_is_named() {
    let names: std::vec::Vec<_> = Layout::ALL.iter().map(|layout| layout.name()).collect();
    let form = std::format!("set dev input layout={}", names.join("|"));
    assert!(QUERIES.iter().any(|step| step.form == form), "{form}");
}
