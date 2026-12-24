//! Keys typed while a program holds the console.
//!
//! Attack: `limits.rs::keys_typed_ahead_stop_at_max_ahead`, more keys than
//! it keeps

use zeroize::Zeroize;

use crate::MAX_LINE;

/// The most keys [`Ahead`] keeps: four full lines.
pub const MAX_AHEAD: usize = 4 * MAX_LINE;

/// Keys kept in the order they were typed, for the lines read after the
/// program ends. They may hold a password, so a key is wiped once taken and
/// the rest when dropped.
#[expect(
    missing_debug_implementations,
    reason = "it holds typed passwords, which are never printed"
)]
pub struct Ahead {
    keys: [u8; MAX_AHEAD],
    len: usize,
    cut: bool,
}

impl Drop for Ahead {
    fn drop(&mut self) {
        self.clear();
    }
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

    /// Keeps `key` after the others. When [`MAX_AHEAD`] wait, the line it
    /// belongs to is dropped whole, so no line is ever run cut short.
    pub fn push(&mut self, key: u8) {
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

    /// Whether `key` ends or continues a line already dropped, for the keys
    /// that come once the kept ones are taken.
    pub const fn skips(&mut self, key: u8) -> bool {
        let skipped = self.cut;
        self.cut = skipped && key != b'\n';
        skipped
    }

    /// Takes the key typed first.
    pub fn take(&mut self) -> Option<u8> {
        self.len = self.len.checked_sub(1)?;
        let key = core::mem::take(&mut self.keys[0]);
        self.keys.rotate_left(1);
        Some(key)
    }

    /// Forgets every key.
    pub fn clear(&mut self) {
        self.keys.zeroize();
        self.len = 0;
        self.cut = false;
    }
}
