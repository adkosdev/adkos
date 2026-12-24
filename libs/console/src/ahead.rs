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
    cut: bool,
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

    /// The next key: the first one kept, or else one that `receive` waits
    /// for.
    pub fn next_key<E>(&mut self, mut receive: impl FnMut() -> Result<u8, E>) -> Result<u8, E> {
        if let Some(key) = self.take() {
            return Ok(key);
        }
        loop {
            let key = receive()?;
            if !self.skips(key) {
                return Ok(key);
            }
        }
    }

    /// Keeps `key` after the others. When [`MAX_AHEAD`] wait, the line it
    /// belongs to is dropped whole, up to its enter.
    fn push(&mut self, key: u8) {
        if self.skips(key) {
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
        self.cut = key != b'\n';
    }

    /// Whether `key` ends or continues a line already dropped.
    const fn skips(&mut self, key: u8) -> bool {
        let skipped = self.cut;
        self.cut = skipped && key != b'\n';
        skipped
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
    }
}
