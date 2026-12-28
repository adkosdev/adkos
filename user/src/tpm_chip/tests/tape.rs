//! A TPM on tape: the commands a story sent to swtpm and what it answered,
//! played back to the code that sends them again, whole or with one answer
//! broken.

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::vec::Vec;
use core::cell::RefCell;
use core::fmt::Write;

use adkos_bytes::be;

use super::super::Failure;
use super::live::Swtpm;
use crate::tpm::{Device, PATIENCE};

const SESSIONS: [u8; 2] = [0x80, 0x02];
const PASSWORD: u32 = 0x4000_0009;
const HEADER: usize = 10;
const CREATE_PRIMARY: u32 = 0x131;
pub(super) const LOAD: u32 = 0x157;
const START_AUTH_SESSION: u32 = 0x176;
pub(super) const EVICT: u32 = 0x120;
const FLUSH: u32 = 0x165;
/// `TPM_RC_FAILURE`.
pub(super) const FAILED: [u8; HEADER] = [0x80, 1, 0, 0, 0, 10, 0, 0, 1, 1];
pub(super) const DONE: [u8; HEADER] = [0x80, 1, 0, 0, 0, 10, 0, 0, 0, 0];

pub(super) type Answer = Result<Vec<u8>, Failure>;
/// A command and the TPM's answer to it.
pub(super) type Exchange = (Vec<u8>, Vec<u8>);

/// The code of a command and the word after it, if any: the handle, index
/// or capability it is about. For `EvictControl`, which names the owner first,
/// it is the object.
pub(super) type Command = (u32, u32);

/// What comes in place of an answer of the tape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Break {
    /// The TPM fails the command.
    Failed,
    /// Nothing comes back.
    Gone,
    /// The TPM's HMAC over the answer is another one.
    Forged,
    /// Nothing follows the handle of what the command loaded.
    Cut,
    /// The session starts with an empty nonce of the TPM.
    NoNonce,
    /// The first byte of what `ActivateCredential` gives back is another one.
    OtherCredential,
}

impl Break {
    fn answer(self, recorded: &[u8]) -> Answer {
        const CUT: u8 = 14;
        const CREDENTIAL: usize = HEADER + 4 + 2;
        let mut answer = recorded.to_vec();
        match self {
            Self::Failed => answer = FAILED.to_vec(),
            Self::Gone => return Err("gone"),
            Self::Forged => *answer.last_mut().unwrap() ^= 1,
            Self::Cut => {
                answer.truncate(CUT.into());
                answer[2..6].copy_from_slice(&[0, 0, 0, CUT]);
            }
            Self::NoNonce => {
                answer.truncate(CUT.into());
                answer.extend([0, 0]);
                answer[5] = CUT + 2;
            }
            Self::OtherCredential => answer[CREDENTIAL] ^= 1,
        }
        Ok(answer)
    }
}

/// A TPM played from tape or, while recording, swtpm.
#[derive(Debug, Default)]
pub(super) struct Tape {
    pub(super) exchanges: Vec<Exchange>,
    next: usize,
    broken: Option<(usize, Break)>,
    /// The commands that came after the broken answer, but for flushes: they
    /// are off the tape and get no answer.
    pub(super) after: Option<Vec<Command>>,
    /// The commands it was given another patience for than [`PATIENCE`].
    pub(super) patient: Vec<(u32, u64)>,
    /// The objects and sessions it holds.
    pub(super) loaded: BTreeSet<u32>,
    pub(super) live: Option<Swtpm>,
}

impl Tape {
    /// The tape of `exchanges`, with one answer `broken`.
    pub(super) fn new(exchanges: Vec<Exchange>, broken: Option<(usize, Break)>) -> Self {
        Self {
            exchanges,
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

    /// The tape as [`read`] reads it.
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

    fn answer(&mut self, command: &[u8]) -> Answer {
        if let Some(live) = &mut self.live {
            let answer = live.call(command);
            self.exchanges.push((command.to_vec(), answer.clone()));
            return Ok(answer);
        }
        if let Some(after) = &mut self.after {
            if flushes(command) {
                return Ok(DONE.to_vec());
            }
            after.push(told_apart(command));
            return Err("off the tape");
        }
        let at = self.next;
        let (recorded, answer) = self.exchanges.get(at).expect("past the end of the tape");
        assert_eq!(command, recorded, "command {at} is not the one recorded");
        self.next = at.checked_add(1).unwrap();
        match self.broken {
            Some((broken, how)) if broken == at => {
                self.after = Some(Vec::new());
                how.answer(answer)
            }
            _ => Ok(answer.clone()),
        }
    }

    /// Keeps count of what `command` loaded into the TPM or unloaded, by the
    /// answer it got.
    fn count(&mut self, command: &[u8], answer: &[u8]) {
        if word(answer, 6) != 0 {
            return;
        }
        match code(command) {
            _ if loads(command) => {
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
    fn call_within(&mut self, command: &[u8], patience: u64) -> Answer {
        let mut tape = self.borrow_mut();
        if patience != PATIENCE {
            tape.patient.push((code(command), patience));
        }
        let answer = tape.answer(command)?;
        tape.count(command, &answer);
        Ok(answer)
    }

    fn flush(&mut self, handle: u32) {
        self.call_within(&adkos_tpm::flush(handle), PATIENCE)
            .unwrap_or_default();
    }
}

fn word(bytes: &[u8], at: usize) -> u32 {
    be::u32(*bytes[at..].first_chunk().unwrap())
}

pub(super) fn told_apart(command: &[u8]) -> Command {
    let at = if code(command) == EVICT {
        HEADER + 4
    } else {
        HEADER
    };
    let about = command[at..].first_chunk().map_or(0, |&word| be::u32(word));
    (code(command), about)
}

pub(super) fn code(command: &[u8]) -> u32 {
    word(command, 6)
}

/// The session `command` is authorized with, when it asks the TPM to close it
/// once it answered.
fn closed(command: &[u8]) -> Option<u32> {
    const CONTINUE: u8 = 1;
    if command[..2] != SESSIONS {
        return None;
    }
    let area = match code(command) {
        0x149 => 26,
        EVICT | 0x122 | 0x134 | 0x135 | 0x137 | 0x147 | 0x14e | 0x151 => 22,
        _ => 18,
    };
    let session = &command[area..];
    let nonce = usize::from(be::u16([session[4], session[5]]));
    (session[6..][nonce] & CONTINUE == 0).then(|| word(session, 0))
}

/// Whether `command` loads something into the TPM.
pub(super) fn loads(command: &[u8]) -> bool {
    [CREATE_PRIMARY, LOAD, START_AUTH_SESSION].contains(&code(command))
}

pub(super) fn flushes(command: &[u8]) -> bool {
    code(command) == FLUSH
}

/// Whether the TPM's HMAC ends the answer to `command`.
pub(super) fn authenticated(command: &[u8], answer: &[u8]) -> bool {
    closed(command).is_some_and(|session| session != PASSWORD) && word(answer, 6) == 0
}

/// The exchanges written in `text`, a command and its answer in hex a line.
pub(super) fn read(text: &str) -> Vec<Exchange> {
    let exchange = |line: &str| {
        let (command, answer) = line.split_once(' ').unwrap();
        (bytes(command), bytes(answer))
    };
    text.lines().map(exchange).collect()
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
