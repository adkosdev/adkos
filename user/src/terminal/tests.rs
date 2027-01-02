use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::{Cell, RefCell};

use adkos_console::MAX_AHEAD;
use adkos_protocols::account;
use adkos_protocols::directory::Failure;
use adkos_shell::steps::{Asks, Person};
use adkos_wire as wire;

use super::*;
use crate::Ended;
use crate::run_steps::Next;

/// Keys that wait, and what the log and the screen took.
#[derive(Default)]
struct Desk {
    keys: RefCell<VecDeque<u8>>,
    /// The keys typed once those that waited are dropped.
    later: RefCell<VecDeque<u8>>,
    log: RefCell<String>,
    screen: RefCell<String>,
    log_fails: Cell<bool>,
    screen_fails: Cell<bool>,
    drop_fails: Cell<Option<Error>>,
}

fn take(text: &[u8], onto: &RefCell<String>, fails: &Cell<bool>) -> Result<(), Error> {
    if fails.get() {
        return Err(Error::PeerClosed);
    }
    let text = core::str::from_utf8(text).unwrap();
    onto.borrow_mut().push_str(text);
    Ok(())
}

impl Device for Desk {
    fn key(&self) -> Result<Typed, Error> {
        self.keys
            .borrow_mut()
            .pop_front()
            .map(Typed::Byte)
            .ok_or(Error::PeerClosed)
    }

    fn drop_keys(&self) -> Result<(), Error> {
        if let Some(error) = self.drop_fails.take() {
            return Err(error);
        }
        self.keys.replace(self.later.take());
        Ok(())
    }

    fn log(&self, line: &[u8]) -> Result<(), Error> {
        take(line, &self.log, &self.log_fails)?;
        self.log.borrow_mut().push('|');
        Ok(())
    }

    fn show(&self, text: &[u8]) -> Result<(), Error> {
        take(text, &self.screen, &self.screen_fails)
    }
}

fn typing(keys: &[u8]) -> Terminal<Desk> {
    let desk = Desk::default();
    desk.keys.borrow_mut().extend(keys);
    Terminal::new(desk)
}

impl Terminal<Desk> {
    fn seen(&self) -> (String, String) {
        let Desk { log, screen, .. } = &self.device;
        (log.borrow().clone(), screen.borrow().clone())
    }
}

fn pair(log: &str, screen: &str) -> (String, String) {
    (String::from(log), String::from(screen))
}

#[test]
fn a_line_is_printed_once_it_ends_to_the_log_and_the_screen() {
    let mut terminal = typing(b"");
    write!(terminal, "one").unwrap();
    assert_eq!(terminal.seen(), pair("", ""));
    write!(terminal, " two\n\nthree").unwrap();
    assert_eq!(terminal.seen(), pair("one two||", "one two\n\n"));
    let wide = "x".repeat(MAX_PRINTED + 1);
    let mut terminal = typing(b"");
    writeln!(terminal, "{wide}").unwrap();
    let (log, screen) = terminal.seen();
    assert_eq!(
        (log.len(), screen.len()),
        (MAX_PRINTED + 1, MAX_PRINTED + 1)
    );
}

#[test]
fn a_screen_that_refused_text_gets_no_more_and_the_log_goes_on() {
    for (at, logged) in ["two|", "one|two|", "two|"].into_iter().enumerate() {
        let mut terminal = typing(b"");
        terminal.prompt();
        terminal.device.screen_fails.set(true);
        match at {
            0 => terminal.prompt(),
            1 => writeln!(terminal, "one").unwrap(),
            _ => terminal.echo(b"o"),
        }
        terminal.device.screen_fails.set(false);
        writeln!(terminal, "two").unwrap();
        terminal.echo(b"o");
        terminal.prompt();
        assert_eq!(terminal.seen(), pair(logged, "\x1b[33m> \x1b[0m"));
    }
}

#[test]
fn a_line_that_the_log_refuses_is_not_printed() {
    let mut terminal = typing(b"");
    terminal.device.log_fails.set(true);
    assert_eq!(writeln!(terminal, "one"), Err(fmt::Error));
    assert_eq!(terminal.log(format_args!("one")), Err(fmt::Error));
    assert_eq!(terminal.seen(), pair("", ""));
}

#[test]
fn the_longest_words_of_a_recovery_key_go_from_the_keys_to_the_message() {
    let words = ["abstract"; 24].join(" ");
    let mut terminal = typing(format!("{words}\r").as_bytes());
    let mut line = [0; MAX_LINE];
    let typed = terminal.ask(&mut line, false).unwrap();
    let recover = account::RecoverRequest::default().with_code(wire::Text(typed));
    let level = account::SINCE;
    let mut bytes = [0; adkos_abi::MAX_MESSAGE];
    let (len, _) = wire::encode(&recover, level, &mut bytes, &mut []).unwrap();
    let got: account::RecoverRequest<'_> = wire::decode(&bytes[..len], &[], level).unwrap();
    assert_eq!(got.code.0, words);
    assert!(!terminal.seen().0.contains("abstract"));
}

#[test]
fn what_the_screen_already_shows_goes_to_the_log_alone() {
    let mut terminal = typing(b"");
    terminal.log(format_args!("> {}", "ls")).unwrap();
    assert_eq!(terminal.seen(), pair("> ls|", ""));
    let widest = "x".repeat(2 * MAX_LINE);
    assert_eq!(terminal.log(format_args!("{widest}")), Ok(()));
    assert_eq!(terminal.log(format_args!("{widest}x")), Err(fmt::Error));
}

/// The log is ASCII, and tells `ñ` from `é`; the screen shows them.
#[test]
fn the_log_tells_one_letter_from_another() {
    let mut terminal = typing(b"");
    writeln!(terminal, "a\u{f1}o 5 \u{20ac}").unwrap();
    terminal.log(format_args!("> rm /\u{e9}")).unwrap();
    let log = "a\\u{f1}o 5 \\u{20ac}|> rm /\\u{e9}|";
    assert_eq!(terminal.seen(), pair(log, "a\u{f1}o 5 \u{20ac}\n"));
}

#[test]
fn a_secret_that_not_every_keyboard_has_is_asked_for_again() {
    let mut terminal = typing("contraseña\r".as_bytes());
    terminal.device.later.borrow_mut().extend(b"word\r");
    let mut line = [0; MAX_LINE];
    assert_eq!(terminal.ask(&mut line, false), Ok("word"));
    let why = prompt::refusal(Missed::Secret);
    assert_eq!(terminal.seen().0, format!("error: {why}|type it again:|"));
    let mut terminal = typing("ña\r".as_bytes());
    assert_eq!(terminal.ask(&mut line, true), Ok("ña"));
}

#[test]
fn a_line_is_asked_for_trimmed_and_echoed_only_when_shown() {
    let mut line = [0; MAX_LINE];
    let mut terminal = typing(b" ana  \r");
    assert_eq!(terminal.ask(&mut line, true), Ok("ana"));
    assert!(terminal.seen().1.starts_with(" ana  "));
    let mut terminal = typing(b"word\r");
    assert_eq!(terminal.ask(&mut line, false), Ok("word"));
    assert_eq!(terminal.seen(), pair("", "keyboard us, Tab changes it: \n"));
    assert_eq!(terminal.ask(&mut line, true), Err(fmt::Error));
}

/// The keys typed before the tab were read in the other layout, so they are
/// forgotten.
#[test]
fn a_tab_changes_the_layout_of_a_secret_and_starts_it_again() {
    let mut line = [0; MAX_LINE];
    let mut terminal = typing(b"wo\tword\r\t\tkey\ra\tb\r");
    assert_eq!(terminal.ask(&mut line, false), Ok("word"));
    let [us, es] = ["us", "es"].map(|name| format!("keyboard {name}, Tab changes it: "));
    assert_eq!(terminal.seen().1, format!("{us}\n{es}\n"));
    assert_eq!(terminal.ask(&mut line, false), Ok("key"));
    assert!(terminal.seen().1.ends_with(&format!("{es}\n{us}\n{es}\n")));
    assert_eq!(terminal.typing.expose().layout().name(), "es");
    terminal.device.later.borrow_mut().extend(b"c\r");
    assert_eq!(terminal.ask(&mut line, true), Ok("c"));
}

#[test]
fn a_line_that_lost_something_is_asked_for_again_without_the_keys_after_it() {
    let mut terminal = typing("secreto\u{303}ñ\ryes\r".as_bytes());
    terminal.device.later.borrow_mut().extend(b"word\r");
    terminal.device.drop_fails.set(Some(Error::TimedOut));
    let mut line = [0; MAX_LINE];
    assert_eq!(terminal.ask(&mut line, false), Ok("word"));
    let (log, screen) = terminal.seen();
    let why = prompt::refusal(Missed::Character);
    assert_eq!(log, format!("error: {why}|type it again:|"));
    let layout = "keyboard us, Tab changes it: ";
    assert_eq!(
        screen,
        format!("{layout}\nerror: {why}\ntype it again:\n{layout}\n")
    );
    assert!(line[4..].iter().all(|&byte| byte == 0));
}

#[test]
fn nothing_is_asked_again_while_older_keys_could_answer_it() {
    let mut terminal = typing(b"a\tb\ryes\r");
    terminal.device.drop_fails.set(Some(Error::BadHandle));
    assert_eq!(terminal.ask(&mut [0; MAX_LINE], true), Err(fmt::Error));
    assert!(!terminal.seen().1.contains("again"));
}

/// A program that ends after `keys` were typed.
struct Busy(VecDeque<u8>);

impl Running for Busy {
    fn next(&mut self) -> Result<Next, Error> {
        let key = self.0.pop_front();
        Ok(key.map_or(Next::End, |key| Next::Key(Some(Typed::Byte(key)))))
    }

    fn serve(&mut self, _: u64, _: &mut [u8; MAX_MESSAGE]) {
        panic!("it asks for nothing")
    }

    fn kill(&mut self) -> bool {
        panic!("nobody stops it")
    }

    fn ended<'r>(&mut self, _: &'r mut [u8; MAX_MESSAGE]) -> Result<Ended<'r>, Error> {
        Ok(Ended::Exited(0))
    }
}

#[test]
fn keys_typed_while_a_program_runs_come_before_the_others_or_are_dropped() {
    let typed = |drops: bool| {
        let mut terminal = typing(b"b");
        let mut busy = Busy(VecDeque::from(Vec::from(*b"a")));
        terminal.follow(&mut busy, &mut [0; MAX_MESSAGE]);
        if drops {
            terminal.drop_pending().unwrap();
        }
        [terminal.next(), terminal.next(), terminal.next()]
    };
    assert_eq!(typed(false), [Some(b'a'), Some(b'b'), None]);
    assert_eq!(typed(true), [None; 3]);
}

/// A terminal where a program ran while `cd notes` and more than the keys
/// kept were typed, and the person ended the last line once it had ended.
fn overrun() -> Terminal<Desk> {
    let mut terminal = typing(b"the rest of it\nword\n");
    terminal.device.later.borrow_mut().extend(b"ls\n");
    let mut lines = Vec::from(*b"cd notes\n");
    lines.extend([b'x'; MAX_AHEAD]);
    lines.extend(b"\nrm b\nrm ");
    let mut busy = Busy(VecDeque::from(lines));
    terminal.follow(&mut busy, &mut [0; MAX_MESSAGE]);
    let mut line = [0; MAX_LINE];
    assert_eq!(terminal.ask(&mut line, true), Ok("cd notes"));
    terminal
}

/// The lines kept are typed first. In place of those lost comes an error on
/// a row of its own, and no part of them makes another line.
#[test]
fn lines_lost_while_a_program_ran_are_told_in_their_place() {
    let mut terminal = overrun();
    let mut editor = Editor::new();
    let lost = prompt::type_line(&mut terminal, &mut editor, true);
    assert_eq!(lost, Some(Err(Missed::Ahead)));
    assert_eq!(editor.line(), b"");
    assert!(terminal.seen().1.ends_with("cd notes\n\n"));
    let left = terminal
        .device
        .keys
        .borrow()
        .iter()
        .copied()
        .collect::<Vec<_>>();
    assert_eq!(left, b"word\n");
}

/// A password that was lost is asked for again, not taken from what comes
/// after it.
#[test]
fn a_secret_lost_while_a_program_ran_is_asked_for_again() {
    let mut terminal = overrun();
    let mut line = [0; MAX_LINE];
    assert_eq!(terminal.ask(&mut line, false), Ok("ls"));
    let (log, screen) = terminal.seen();
    assert!(
        log.contains("were lost") && log.ends_with("type it again:|"),
        "{log}"
    );
    assert!(
        screen.contains("changes it: \nerror") && !screen.contains("ls"),
        "{screen}"
    );
}

#[test]
fn only_yes_typed_after_the_question_goes_on() {
    for (keys, goes) in [(&b"yes\r"[..], true), (b"no\r", false)] {
        let mut terminal = typing(b"yes\r");
        terminal.device.later.borrow_mut().extend(keys);
        let asked = Asks::confirmed(&mut terminal, "remove it");
        assert_eq!(asked, Ok(goes), "{keys:?}");
    }
}

#[test]
fn a_fault_of_the_files_says_why() {
    let gone = files::Fault::Failed(files::Refusal::Directory(Failure::NotFound));
    let explained = files::explain(files::Refusal::Directory(Failure::NotFound));
    for (fault, why) in [
        (gone, explained),
        (
            files::Fault::Status(0x1f),
            "the files service answered status 0x1f",
        ),
        (
            files::Fault::Channel(Error::PeerClosed),
            "no storage: the files service has ended; its last line says why",
        ),
        (
            files::Fault::Channel(Error::NoMemory),
            "the files service did not answer: NoMemory",
        ),
    ] {
        let mut terminal = typing(b"");
        terminal.fault(fault).unwrap();
        assert_eq!(terminal.seen().0, alloc::format!("error: {why}|"));
    }
}
