//! Any text as a shell line: parsing never panics, and a line that parses
//! reads back the same from its canonical form. The unit parsers get the
//! same text, and any date of a file is shown as they read it. A line on `proc`, `sys`, `dev`, `disk` or `user` asks only
//! for a path inside its kind's branch, at most one name deep. A line on a file names
//! whole paths from the root, without `.`, `..` or empty parts, from any
//! current directory, and a pattern acts only on entries of its own
//! directory, whatever names the files service lists. A line on a user
//! shows at most its first two words, a plain name and one known word, and one
//! that may change the disk its first word and known ones. A line
//! that writes a file below `~` shows at most its first word and that file,
//! and one that runs names a plain file. A line that starts a program names
//! it, and a file it lends, by a whole path. Every run starts with the lines
//! that `help` lists, so a new one is checked before it is merged.
#![no_main]

use adkos_shell::files::{self, MAX_PATH, Place};
use adkos_shell::{clock, disk, grammar::Line, help, home, net, run, system, units, users};
use libfuzzer_sys::fuzz_target;

fuzz_target!(
    init: {
        for step in help::steps() {
            check(&step.form.replace(['[', ']', '<', '>'], ""));
        }
    },
    |data: &[u8]| {
        if let Some(date) = data.first_chunk().copied().map(u64::from_le_bytes) {
            let shown = units::dated(date);
            assert_eq!(shown.is_none(), date == 0);
            assert!(shown.is_none_or(|shown| units::date(&shown).is_some()));
        }
        if let Ok(text) = core::str::from_utf8(data) {
            check(text);
        }
    }
);

/// Asserts all that the shell promises of `text` as a line.
fn check(text: &str) {
    let _ = (units::size(text), units::duration(text), units::date(text));
    if users::is_on_a_user(text) {
        let mut shown = String::new();
        let _ = users::write_shown(text, &mut shown);
        let shown: Vec<&str> = shown.split(' ').collect();
        assert!(shown.len() <= 4, "{text:?} showed {shown:?}");
        assert!(
            shown.get(2).is_none_or(|name| users::is_plain(name)),
            "{text:?} showed {shown:?}"
        );
        assert!(
            shown
                .get(3)
                .is_none_or(|word| ["recovery", "password"].contains(word)),
            "{text:?} showed {shown:?}"
        );
        if let Some(Err(refused)) = users::ask(text) {
            let _ = refused.to_string();
        }
    }
    if disk::hides(text) {
        let mut shown = String::new();
        let _ = disk::write_shown(text, &mut shown);
        let known = |word: &str| ["disk", "password", "recovery"].contains(&word);
        assert!(shown.split(' ').count() <= 3, "{text:?} showed {shown:?}");
        assert!(
            shown.split(' ').skip(1).all(known),
            "{text:?} showed {shown:?}"
        );
        if let Some(Err(refused)) = disk::change(text) {
            let _ = refused.to_string();
        }
    }
    if home::hides(text) {
        let mut shown = String::new();
        let _ = home::write_shown(text, &mut shown);
        let path = shown
            .split_once(' ')
            .map_or(shown.as_str(), |(_, path)| path);
        assert!(
            path == "~" || home::item(path).is_some(),
            "{text:?} showed {shown:?}"
        );
    }
    match home::ask(text) {
        Some(Ok(asked)) => assert!(users::is_plain(asked.item), "{text:?} names {asked:?}"),
        Some(Err(refused)) => _ = refused.to_string(),
        None => {}
    }
    let here = Place::root().join(text).unwrap_or_default();
    assert_whole(here.as_str(), text);
    let Ok(line) = Line::parse(text) else {
        return;
    };
    if let Some(Ok(time)) = clock::ask(&line) {
        let shown = units::dated(time).and_then(|shown| units::date(&shown));
        assert!(time == 0 || shown.and_then(units::Date::nanoseconds) == Some(time));
    }
    if let Some(Err(refused)) = net::ask(&line) {
        let _ = refused.to_string();
    }
    match run::ask(&line, &here) {
        Some(Ok(launch)) => {
            if let run::Program::File(place) = launch.program {
                assert_whole(place.as_str(), text);
            }
            match launch.grant {
                Some(run::Grant::File(place)) => assert_whole(place.as_str(), text),
                Some(run::Grant::Item(name)) => {
                    assert!(users::is_plain(name), "{text:?} lends {name:?}");
                }
                Some(run::Grant::Network) | None => {}
            }
        }
        Some(Err(refused)) => _ = refused.to_string(),
        None => {}
    }
    match disk::ask(&line) {
        Some(Ok(disk::Ask::Install(install))) => assert!(!install.disk.is_empty(), "{text:?}"),
        Some(Ok(disk::Ask::Erase(erase))) => assert!(!erase.disk.is_empty(), "{text:?}"),
        Some(Ok(disk::Ask::Check | disk::Ask::Password | disk::Ask::Recovery)) | None => {}
        Some(Err(refused)) => _ = refused.to_string(),
    }
    if let Some(Ok(asked)) = help::ask(&line) {
        let _ = asked.to_string();
    }
    if let Some(Ok(query)) = system::query(&line) {
        let path = query.path().to_string();
        let segments: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();
        assert!(
            matches!(
                segments.as_slice(),
                ["proc" | "sys" | "dev"] | ["proc" | "sys" | "dev", _] | ["disk" | "user"]
            ),
            "{text:?} asks for {path:?}"
        );
        let mut out = String::new();
        let _ = query.answer(text, &mut out);
    }
    if let Some(Ok(request)) = files::request(&line, &here) {
        assert_whole(request.at.as_str(), text);
        assert_whole(request.to.as_str(), text);
        if let Some(pattern) = request.pattern {
            assert!(
                !pattern.contains('/'),
                "{text:?} gave the pattern {pattern:?}"
            );
            if let Some(one) = request.on(text) {
                assert_whole(one.at.as_str(), text);
                assert_eq!(one.at.parent(), request.at, "{text:?} left its directory");
            }
        }
    }
    if let Some(save) = line.save
        && let Ok(at) = files::resolve(&here, save.path)
    {
        assert_whole(at.as_str(), text);
    }
    let written = line.to_string();
    assert_eq!(
        Line::parse(&written),
        Ok(line),
        "{text:?} was written back as {written:?}"
    );
}

/// Asserts that `path` is whole: from the root, within the service's limit,
/// with no `.`, `..` or empty part.
fn assert_whole(path: &str, text: &str) {
    assert!(
        path.starts_with('/') && path.len() <= MAX_PATH,
        "{text:?} gave {path:?}"
    );
    if path != "/" {
        let parts = path[1..].split('/');
        assert!(
            parts
                .into_iter()
                .all(|part| !matches!(part, "" | "." | "..")),
            "{text:?} gave {path:?}"
        );
    }
}
