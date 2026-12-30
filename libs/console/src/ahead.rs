//! Keys typed while a program holds the console.
//!
//! Attack: `mutants libs/console/src/ahead.rs`

use zeroize::Zeroize;

/// The most keys [`Ahead`] keeps, enters included: three full
/// lines fit.
pub const MAX_AHEAD: usize = 640;

/// What Ctrl+C sends, which stops the program that holds the console.
pub const STOP: u8 = 3;

/// Keys kept in the order they were typed, for the lines read after the
/// program ends. They may hold a password, so a key is wiped once taken, and
/// a program keeps this in a `Secret`, which wipes the rest when dropped.
#[expect(
    missing_debug_implementations,
    reason = "it holds typed passwords, which are never printed"
)]
pub struct Ahead {
    keys: [u8; MAX_AHEAD],
    len: usize,
    /// Whether what was typed after the keys kept was lost.
    cut: bool,
    /// Whether the last line lost has not ended.
    open: bool,
}

impl Default for Ahead {
    fn default() -> Self {
        Self::new()
    }
}

impl Ahead {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            keys: [0; MAX_AHEAD],
            len: 0,
            cut: false,
            open: false,
        }
    }

    /// Whether `key`, typed while a program runs, stops it, which forgets
    /// the keys typed before; any other is kept for the next line.
    pub fn stops(&mut self, key: u8) -> bool {
        let stops = key == STOP;
        if stops {
            self.zeroize();
        } else {
            self.push(key);
        }
        stops
    }

    /// Whether what was typed after the keys kept, all taken by now, was
    /// lost, which it tells once. If the last line lost has not ended,
    /// `receive` waits for the rest of it first, which is lost too: it would
    /// make a line of its own.
    pub fn lost<E>(&mut self, mut receive: impl FnMut() -> Result<u8, E>) -> bool {
        if self.len > 0 || !core::mem::take(&mut self.cut) {
            return false;
        }
        while core::mem::take(&mut self.open) {
            self.open = receive().is_ok_and(|key| key != b'\n');
        }
        true
    }

    /// The next key: the first one kept, or else one that `receive` waits
    /// for.
    pub fn next_key<E>(&mut self, receive: impl FnOnce() -> Result<u8, E>) -> Result<u8, E> {
        self.take().map_or_else(receive, Ok)
    }

    /// Keeps `key` after the others. When [`MAX_AHEAD`] wait, the line it
    /// belongs to is dropped whole, and so is what is typed until those kept
    /// are taken: a line may need what the one before it did.
    fn push(&mut self, key: u8) {
        if self.cut {
            self.open = key != b'\n';
            return;
        }
        if let Some(slot) = self.keys.get_mut(self.len) {
            *slot = key;
            self.len = self.len.saturating_add(1);
            return;
        }
        let whole = self.keys.iter().rposition(|&key| key == b'\n');
        self.len = whole.map_or(0, |end| end.saturating_add(1));
        self.keys
            .iter_mut()
            .skip(self.len)
            .for_each(Zeroize::zeroize);
        self.cut = true;
        self.open = key != b'\n';
    }

    /// Takes the key typed first.
    fn take(&mut self) -> Option<u8> {
        self.len = self.len.checked_sub(1)?;
        let [first, ..] = &mut self.keys;
        let key = core::mem::take(first);
        self.keys.rotate_left(1);
        Some(key)
    }
}

/// Forgets every key.
impl Zeroize for Ahead {
    fn zeroize(&mut self) {
        self.keys.zeroize();
        self.len = 0;
        self.cut = false;
        self.open = false;
    }
}
