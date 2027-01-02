use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use adkos_shell::steps::Asks;

use super::*;

/// A person who types `lines`, one at each prompt, and what the console
/// showed them.
#[derive(Default)]
pub struct Person {
    lines: VecDeque<String>,
    pub seen: String,
    /// The lines written to the log alone.
    pub logged: String,
    /// For each line typed, whether it was echoed.
    pub shown: Vec<bool>,
    /// How many times the keys typed ahead were dropped.
    dropped: Vec<()>,
    drop_fails: bool,
    /// The layout of the keyboard they type with.
    pub layout: Layout,
}

impl Person {
    pub fn typing(lines: &[&str]) -> Self {
        Self {
            lines: lines.iter().map(ToString::to_string).collect(),
            ..Self::default()
        }
    }

    /// As [`typing`](Self::typing), with keys typed before that cannot be
    /// dropped.
    pub fn stuck(lines: &[&str]) -> Self {
        Self {
            drop_fails: true,
            ..Self::typing(lines)
        }
    }

    /// Whether every line was asked for.
    pub fn is_done(&self) -> bool {
        self.lines.is_empty()
    }
}

impl Write for Person {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.seen.push_str(text);
        Ok(())
    }
}

impl Asks for Person {
    fn confirmed(&mut self, question: &str) -> Result<bool, fmt::Error> {
        confirmed(question, self)
    }

    fn log(&mut self, line: fmt::Arguments<'_>) -> fmt::Result {
        writeln!(self.logged, "{line}")
    }
}

impl Console for Person {
    fn drop_pending(&mut self) -> Result<(), Error> {
        if self.drop_fails {
            return Err(Error::BadHandle);
        }
        self.dropped.push(());
        Ok(())
    }

    fn ask<'l>(
        &mut self,
        line: &'l mut [u8; MAX_LINE],
        shown: bool,
    ) -> Result<&'l str, fmt::Error> {
        let typed = self.lines.pop_front().ok_or(fmt::Error)?;
        self.shown.push(shown);
        let held = line.get_mut(..typed.len()).unwrap();
        held.copy_from_slice(typed.as_bytes());
        Ok(core::str::from_utf8(held).unwrap())
    }

    fn layout(&self) -> Layout {
        self.layout
    }

    fn set_layout(&mut self, layout: Layout) {
        self.layout = layout;
    }
}

#[test]
fn only_yes_typed_after_the_question_confirms() {
    for (typed, goes) in [("yes", true), ("y", false), ("YES", false), ("", false)] {
        let mut person = Person::typing(&[typed]);
        assert_eq!(confirmed("remove it", &mut person), Ok(goes), "{typed}");
        let after = if goes { "" } else { "nothing changed\n" };
        assert_eq!(person.seen, alloc::format!("remove it? type yes\n{after}"));
        assert_eq!((person.dropped.len(), &*person.shown), (1, &[true][..]));
    }
}

#[test]
fn a_question_is_not_asked_while_older_keys_could_answer_it() {
    let keys = "error: the keys typed before could not be dropped; nothing changed\n";
    let mut person = Person::stuck(&["yes"]);
    assert_eq!(confirmed("remove it", &mut person), Ok(false));
    assert_eq!((&*person.seen, person.is_done()), (keys, false));
    let mut person = Person::stuck(&["yes"]);
    let removed = removal_confirmed("yes", Care::default(), &mut person);
    assert_eq!(removed, Ok(false));
    assert_eq!((&*person.seen, person.is_done()), (keys, false));
}

#[test]
fn an_account_is_removed_only_once_its_name_is_typed_back() {
    let asked = "removing ana cannot be undone; type its name to go on:\n";
    let forced = Care {
        force: true,
        ..Care::default()
    };
    for care in [Care::default(), forced] {
        for (typed, goes) in [("ana", true), ("yes", false), ("Ana", false), ("", false)] {
            let mut person = Person::typing(&[typed]);
            assert_eq!(removal_confirmed("ana", care, &mut person), Ok(goes));
            let after = if goes { "" } else { "nothing changed\n" };
            assert_eq!(person.seen, alloc::format!("{asked}{after}"), "{typed}");
            assert_eq!(person.dropped.len(), 1);
        }
    }
    let dry = Care {
        dry: true,
        ..forced
    };
    let mut person = Person::typing(&["ana"]);
    assert_eq!(removal_confirmed("ana", dry, &mut person), Ok(false));
    assert_eq!(person.seen, "user ana\n--dry: nothing changed\n");
    assert!(!person.is_done());
}

#[test]
fn a_new_secret_is_typed_twice_and_never_echoed() {
    for (again, kept) in [("secret", Some("secret")), ("secrey", None), ("", None)] {
        let mut person = Person::typing(&["secret", again]);
        let (mut new, mut second) = (Secret::unfilled(), Secret::unfilled());
        let asked = ask_new(
            &mut person,
            format_args!("new password:"),
            &mut new,
            &mut second,
        );
        assert_eq!(asked, Ok(kept));
        assert_eq!(person.seen, "new password:\ntype it again:\n");
        assert_eq!(person.shown, [false, false]);
    }
}

/// A keyboard with `keys` left to type, and what the screen got.
struct Desk<'k> {
    keys: core::slice::Iter<'k, u8>,
    screen: Vec<u8>,
}

impl Keys for Desk<'_> {
    fn next(&mut self) -> Option<u8> {
        self.keys.next().copied()
    }

    fn lost(&mut self) -> bool {
        false
    }

    fn echo(&mut self, bytes: &[u8]) {
        self.screen.extend_from_slice(bytes);
    }

    fn change_layout(&mut self) {
        self.screen.push(b'\t');
    }
}

/// The line that the keys of `desk` type.
fn read(desk: &mut Desk<'_>, shown: bool) -> Option<Vec<u8>> {
    let mut editor = Editor::new();
    assert_eq!(type_line(desk, &mut editor, shown)?, Ok(()));
    Some(Vec::from(editor.line()))
}

fn desk(keys: &[u8]) -> Desk<'_> {
    Desk {
        keys: keys.iter(),
        screen: Vec::new(),
    }
}

#[test]
fn a_line_is_read_up_to_its_enter_and_shown_as_typed() {
    let mut desk = desk(b"ls\nrest");
    assert_eq!(read(&mut desk, true).unwrap(), b"ls");
    assert_eq!(desk.screen, b"ls\n");
    assert_eq!(desk.keys.as_slice(), b"rest");
}

#[test]
fn a_hidden_line_shows_only_that_it_ended() {
    let mut desk = desk(b"pasx\x7fs\n");
    assert_eq!(read(&mut desk, false).unwrap(), b"pass");
    assert_eq!(desk.screen, b"\n");
}

#[test]
fn keys_that_end_before_the_enter_give_no_line() {
    for shown in [true, false] {
        let mut desk = desk(b"half");
        assert_eq!(read(&mut desk, shown), None);
        assert_eq!(desk.screen.is_empty(), !shown);
    }
}

#[test]
fn a_line_fills_at_most_its_buffer() {
    let typed = [&[b'a'; MAX_LINE][..], b"\n"].concat();
    let read = read(&mut desk(&typed), false).unwrap();
    assert!(read.iter().all(|&key| key == b'a'));
    assert_eq!(read.len(), MAX_LINE);
}

#[test]
fn a_tab_starts_a_hidden_line_again() {
    let mut desk = desk(b"wo\x1b\tword\n");
    assert_eq!(read(&mut desk, false).unwrap(), b"word");
    assert_eq!(desk.screen, b"\t\n");
}

#[test]
fn a_line_that_lost_something_is_told_and_forgotten() {
    let long = "a".repeat(MAX_LINE + 1);
    for (typed, shown, missed) in [
        ("contrasen\u{303}a", false, Missed::Character),
        ("pass\tword", true, Missed::Character),
        (&long, false, Missed::End),
    ] {
        let typed = format!("{typed}\n");
        let mut editor = Editor::new();
        let read = type_line(&mut desk(typed.as_bytes()), &mut editor, shown);
        assert_eq!(read, Some(Err(missed)));
        assert!(editor.line().is_empty());
    }
    assert!(refusal(Missed::End).contains(&format!("{MAX_LINE} ")));
}

/// The lines `texts` print, one after the other.
fn printed(texts: &[&str]) -> Vec<String> {
    let (mut held, mut lines) = (Printed::default(), Vec::new());
    for text in texts {
        held.add(text, |line| {
            lines.push(core::str::from_utf8(line).unwrap().to_string());
            Ok(())
        })
        .unwrap();
    }
    lines
}

#[test]
fn a_line_is_printed_whole_once_it_ends() {
    let lines = printed(&["on", "e\ntwo\n\nth", "ree\nnever ended"]);
    assert_eq!(lines, ["one", "two", "", "three"]);
}

#[test]
fn a_control_character_never_reaches_the_screen() {
    assert_eq!(printed(&["a\x1b[2J\r\tb\u{9b}\n"]), ["a?[2J??b?"]);
}

#[test]
fn a_long_line_is_cut_at_a_whole_character_and_the_next_is_not() {
    let fits = "a".repeat(MAX_PRINTED - 1);
    // `é` takes two bytes and one is left, which the `b` after it does not
    // fill.
    let lines = printed(&[&fits, "éb", "\nnext\n"]);
    assert_eq!(lines, [format!("{fits}~").as_str(), "next"]);
    // Three bytes are left: the face takes four, and the `b` after it would
    // fit but is cut with it.
    let short = "a".repeat(MAX_PRINTED - 3);
    let lines = printed(&[&short, "\u{1f600}b\n"]);
    assert_eq!(lines, [format!("{short}~")]);
    let two = "é".repeat(MAX_PRINTED);
    let lines = printed(&[&two, "\n"]);
    assert_eq!(lines, [format!("{}~", "é".repeat(MAX_PRINTED / 2 - 1))]);
}

#[test]
#[cfg_attr(miri, ignore = "a line of millions takes too long")]
fn a_printed_line_stops_at_max_printed() {
    assert_eq!(MAX_PRINTED, 512);
    let full = "a".repeat(512);
    for more in [0, 1, 512 * 9, 2_000_000] {
        let long = "a".repeat(more);
        let lines = printed(&[&full, &long, "\nnext\n"]);
        let cut = format!("{}~", "a".repeat(511));
        let shown = if more == 0 { &full } else { &cut };
        assert_eq!(lines, [shown.as_str(), "next"], "{more}");
    }
}

#[test]
fn a_line_that_could_not_be_printed_is_not_printed_later() {
    let mut held = Printed::default();
    assert_eq!(
        held.add("secret\nrest", |_| Err(fmt::Error)),
        Err(fmt::Error)
    );
    assert!(held.line.expose().iter().all(|&byte| byte == 0));
    let mut lines = 0;
    held.add("\n", |line| {
        assert!(line.is_empty());
        lines += 1;
        Ok(())
    })
    .unwrap();
    assert_eq!(lines, 1);
}
