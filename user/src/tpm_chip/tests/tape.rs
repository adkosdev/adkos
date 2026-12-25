//! A TPM on tape: the commands a story sent to swtpm and what it answered,
//! played back to the code that sends them again, whole or with one answer
//! broken.

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::RefCell;
use core::fmt::Write;

use adkos_bytes::be;

use super::super::{Device, Failure};
use super::live::Swtpm;

const SESSIONS: [u8; 2] = [0x80, 0x02];
const PASSWORD: u32 = 0x4000_0009;
const HEADER: usize = 10;
const CREATE_PRIMARY: u32 = 0x131;
const LOAD: u32 = 0x157;
const START_AUTH_SESSION: u32 = 0x176;
const FLUSH: u32 = 0x165;
/// `TPM_RC_FAILURE`.
const FAILED: [u8; HEADER] = [0x80, 1, 0, 0, 0, 10, 0, 0, 1, 1];
const DONE: [u8; HEADER] = [0x80, 1, 0, 0, 0, 10, 0, 0, 0, 0];

/// How an answer of the tape is broken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Break {
    /// The TPM fails the command.
    Failed,
    /// Nothing comes back.
    Gone,
    /// The TPM's HMAC over the answer is another one.
    Forged,
}

/// A TPM played from tape or, while recording, swtpm.
#[derive(Debug, Default)]
pub(super) struct Tape {
    pub(super) exchanges: Vec<(Vec<u8>, Vec<u8>)>,
    next: usize,
    broken: Option<(usize, Break)>,
    /// Whether an answer was broken already, so what follows is off the tape.
    off: bool,
    /// The objects and sessions it holds.
    pub(super) loaded: BTreeSet<u32>,
    pub(super) live: Option<Swtpm>,
}

impl Tape {
    /// The tape written in `text`, a command and its answer in hex a line,
    /// with one answer `broken`.
    pub(super) fn read(text: &str, broken: Option<(usize, Break)>) -> Self {
        let exchange = |line: &str| {
            let (command, answer) = line.split_once(' ').unwrap();
            (bytes(command), bytes(answer))
        };
        Self {
            exchanges: text.lines().map(exchange).collect(),
            broken,
            ..Self::default()
        }
    }

    /// A tape to record from `live`.
    pub(super) fn record(live: Swtpm) -> Self {
        Self {
            live: Some(live),
            ..Self::default()
        }
    }

    /// The tape as [`Self::read`] reads it.
    pub(super) fn text(&self) -> String {
        let mut text = String::new();
        for (command, answer) in &self.exchanges {
            hex(&mut text, command);
            text.push(' ');
            hex(&mut text, answer);
            text.push('\n');
        }
        text
    }

    /// Whether every exchange was played.
    pub(super) const fn ended(&self) -> bool {
        self.next == self.exchanges.len()
    }

    fn answer(&mut self, command: &[u8]) -> Result<Vec<u8>, Failure> {
        if let Some(live) = &mut self.live {
            let answer = live.call(command);
            self.exchanges.push((command.to_vec(), answer.clone()));
            return Ok(answer);
        }
        if self.off {
            return flushes(command)
                .then(|| DONE.to_vec())
                .ok_or("off the tape");
        }
        let at = self.next;
        let (recorded, answer) = self.exchanges.get(at).expect("past the end of the tape");
        assert_eq!(command, recorded, "command {at} is not the one recorded");
        self.next = at.checked_add(1).unwrap();
        let how = self.broken.filter(|(broken, _)| *broken == at);
        self.off = how.is_some();
        let mut answer = answer.clone();
        match how.map(|(_, how)| how) {
            None => {}
            Some(Break::Failed) => answer = FAILED.to_vec(),
            Some(Break::Gone) => return Err("gone"),
            Some(Break::Forged) => *answer.last_mut().unwrap() ^= 1,
        }
        Ok(answer)
    }

    /// Keeps count of what `command` loaded into the TPM or unloaded, by the
    /// answer it got.
    fn count(&mut self, command: &[u8], answer: &[u8]) {
        if word(answer, 6) != 0 {
            return;
        }
        match code(command) {
            CREATE_PRIMARY | LOAD | START_AUTH_SESSION => {
                assert!(self.loaded.insert(word(answer, HEADER)));
            }
            FLUSH => {
                self.loaded.remove(&word(command, HEADER));
            }
            _ => {}
        }
        if let Some(session) = closed(command) {
            self.loaded.remove(&session);
        }
    }
}

impl Device for &RefCell<Tape> {
    fn call_within(&mut self, command: &[u8], _: u64) -> Result<Vec<u8>, Failure> {
        let mut tape = self.borrow_mut();
        let answer = tape.answer(command)?;
        tape.count(command, &answer);
        Ok(answer)
    }

    fn flush(&mut self, handle: u32) {
        self.call_within(&adkos_tpm::flush(handle), 0)
            .unwrap_or_default();
    }
}

fn word(bytes: &[u8], at: usize) -> u32 {
    be::u32(*bytes[at..].first_chunk().unwrap())
}

fn code(command: &[u8]) -> u32 {
    word(command, 6)
}

/// The session `command` is authorized with, when it asks the TPM to close it
/// once it answered.
fn closed(command: &[u8]) -> Option<u32> {
    const TWO_HANDLES: [u32; 7] = [0x120, 0x122, 0x134, 0x137, 0x147, 0x14e, 0x151];
    const CONTINUE: u8 = 1;
    if command[..2] != SESSIONS {
        return None;
    }
    let area = if TWO_HANDLES.contains(&code(command)) {
        22
    } else {
        18
    };
    let session = &command[area..];
    let nonce = usize::from(be::u16([session[4], session[5]]));
    (session[6..][nonce] & CONTINUE == 0).then(|| word(session, 0))
}

pub(super) fn flushes(command: &[u8]) -> bool {
    code(command) == FLUSH
}

/// Whether the TPM's HMAC ends the answer to `command`.
pub(super) fn authenticated(command: &[u8], answer: &[u8]) -> bool {
    closed(command).is_some_and(|session| session != PASSWORD) && word(answer, 6) == 0
}

/// Writes `bytes` in hex after what `text` holds.
fn hex(text: &mut String, bytes: &[u8]) {
    for byte in bytes {
        write!(text, "{byte:02x}").unwrap();
    }
}

fn bytes(hex: &str) -> Vec<u8> {
    let digit = |digit: u8| u8::try_from(char::from(digit).to_digit(16).unwrap()).unwrap();
    let byte = |pair: &[u8]| digit(pair[0]) << 4 | digit(pair[1]);
    hex.as_bytes().chunks(2).map(byte).collect()
}
