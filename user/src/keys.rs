//! Keys between their driver and the shell, over the `input` protocol, and
//! the bytes that the shell reads of them.
//!
//! Attack: `mutants user/src/keys.rs`

use adkos_console::Ahead;
pub use adkos_hid::Typed;
use adkos_hid::{Held, Press};
use zeroize::Zeroize;

use crate::input::{Event, Held as Told, KeyEvent, PressEvent};

/// The event that tells of `typed`.
#[must_use]
pub fn event(typed: Typed) -> Event {
    match typed {
        Typed::Byte(byte) => Event::Key(KeyEvent::default().with_key(byte)),
        Typed::Press(Press { usage, held }) => {
            let told = [
                (held.shift, Told::SHIFT),
                (held.control, Told::CONTROL),
                (held.right_alt, Told::RIGHT_ALT),
            ];
            let told = told.into_iter().filter(|(held, _)| *held);
            let told = told.fold(Told::default(), |all, (_, one)| all.union(one));
            Event::Press(PressEvent::default().with_usage(usage).with_held(told))
        }
    }
}

/// What `event` tells of, `None` for one that this program does not know.
#[must_use]
pub fn typed(event: Event) -> Option<Typed> {
    match event {
        Event::Key(event) => Some(Typed::Byte(event.key)),
        Event::Press(event) => Some(Typed::Press(Press {
            usage: event.usage,
            held: Held {
                shift: event.held.contains(Told::SHIFT),
                control: event.held.contains(Told::CONTROL),
                right_alt: event.held.contains(Told::RIGHT_ALT),
            },
        })),
        _ => None,
    }
}

/// The most bytes that one key sends.
const MOST_SENT: usize = 4;

/// The bytes of the last key read that nobody took yet.
#[derive(Default)]
struct Sent {
    bytes: [u8; MOST_SENT],
    waiting: usize,
}

impl Sent {
    fn read(&mut self, key: Typed) {
        let byte;
        let sent = match key {
            Typed::Byte(typed) => {
                byte = [typed];
                byte.as_slice()
            }
            Typed::Press(press) => press.sent(),
        };
        self.waiting = sent.len().min(MOST_SENT);
        for (place, &byte) in self.bytes.iter_mut().zip(sent) {
            *place = byte;
        }
    }

    fn take(&mut self) -> Option<u8> {
        self.waiting = self.waiting.checked_sub(1)?;
        let byte = core::mem::take(&mut self.bytes[0]);
        self.bytes.rotate_left(1);
        Some(byte)
    }

    /// The next byte, of a key that `receive` waits for when none is left.
    fn next<E>(&mut self, mut receive: impl FnMut() -> Result<Typed, E>) -> Result<u8, E> {
        loop {
            if let Some(byte) = self.take() {
                return Ok(byte);
            }
            self.read(receive()?);
        }
    }
}

/// What is typed, as the bytes a line reads, those typed while a program ran
/// first. They may hold a password, so a program keeps this in a `Secret`.
#[expect(
    missing_debug_implementations,
    reason = "it holds typed passwords, which are never printed"
)]
#[derive(Default)]
pub struct Typing {
    ahead: Ahead,
    sent: Sent,
}

impl Typing {
    /// Whether `key`, typed while a program runs, stops it, which forgets the
    /// keys typed before; any other is kept for the next line.
    pub fn stops(&mut self, key: Typed) -> bool {
        self.sent.read(key);
        while let Some(byte) = self.sent.take() {
            if self.ahead.stops(byte) {
                return true;
            }
        }
        false
    }

    /// The next byte typed: the first one kept, or else one of the keys that
    /// `receive` waits for.
    pub fn next_byte<E>(&mut self, receive: impl FnMut() -> Result<Typed, E>) -> Result<u8, E> {
        self.ahead.next_key(|| self.sent.next(receive))
    }

    /// Whether what was typed after the keys kept was lost, as
    /// [`Ahead::lost`] tells.
    pub fn lost<E>(&mut self, mut receive: impl FnMut() -> Result<Typed, E>) -> bool {
        self.ahead.lost(|| self.sent.next(&mut receive))
    }
}

/// Forgets every key.
impl Zeroize for Typing {
    fn zeroize(&mut self) {
        self.ahead.zeroize();
        self.sent.bytes.zeroize();
        self.sent.waiting = 0;
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use adkos_console::MAX_AHEAD;

    use super::*;

    #[test]
    fn what_is_typed_comes_back_from_its_event() {
        assert_eq!(typed(event(Typed::Byte(0xc3))), Some(Typed::Byte(0xc3)));
        for bits in 0..8 {
            let held = Held {
                shift: bits & 1 != 0,
                control: bits & 2 != 0,
                right_alt: bits & 4 != 0,
            };
            let press = Typed::Press(Press { usage: 0x33, held });
            assert_eq!(typed(event(press)), Some(press));
        }
    }

    fn press(usage: u8, control: bool) -> Typed {
        let held = Held {
            control,
            ..Held::default()
        };
        Typed::Press(Press { usage, held })
    }

    const UP: u8 = 0x52;
    const ESCAPE: u8 = 0x29;
    const ENTER: u8 = 0x28;
    const C: u8 = 0x06;

    fn all(typing: &mut Typing, keys: &[Typed]) -> Vec<u8> {
        let mut keys = keys.iter().copied();
        let typed = core::iter::from_fn(|| typing.next_byte(|| keys.next().ok_or(())).ok());
        typed.take(2 * MAX_AHEAD).collect()
    }

    #[test]
    fn keys_send_all_their_bytes_in_order() {
        let mut typing = Typing::default();
        assert!(!typing.stops(press(UP, false)));
        assert!(!typing.stops(press(C, false)));
        let typed = [press(ESCAPE, false), press(UP, false), Typed::Byte(b'x')];
        assert_eq!(all(&mut typing, &typed), b"\x1b[Ac\x1b[Ax");
    }

    #[test]
    fn control_c_stops_and_forgets_what_was_typed() {
        let mut typing = Typing::default();
        assert!(!typing.stops(press(UP, false)));
        assert!(typing.stops(press(C, true)));
        assert!(typing.stops(Typed::Byte(3)));
        assert_eq!(all(&mut typing, &[]), b"");
        assert_eq!(typing.next_byte(|| Ok::<_, ()>(press(UP, false))), Ok(0x1b));
        typing.zeroize();
        assert_eq!(all(&mut typing, &[]), b"");
    }

    /// An arrow that meets a full queue goes with the line it is on.
    #[test]
    fn a_key_that_does_not_fit_whole_leaves_none_of_it() {
        for waiting in MAX_AHEAD - 4..=MAX_AHEAD {
            let mut typing = Typing::default();
            assert!(!typing.stops(press(ENTER, false)));
            for _ in 1..waiting {
                typing.stops(press(C, false));
            }
            typing.stops(press(UP, false));
            let mut rest = [press(C, false), press(ENTER, false)].into_iter();
            let fits = waiting + 3 <= MAX_AHEAD;
            assert!(!typing.lost(|| rest.next().ok_or(())));
            let kept = all(&mut typing, &[]);
            assert_eq!(kept.len(), if fits { waiting + 3 } else { 1 }, "{waiting}");
            assert_eq!(typing.lost(|| rest.next().ok_or(())), !fits);
            assert_eq!(rest.next().is_none(), !fits);
        }
    }
}
