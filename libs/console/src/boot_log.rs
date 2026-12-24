//! The text of the boot screen: lines drawn with the terminal font, without
//! memory of what they said, so nothing is ever read back or scrolled.
//!
//! When the last row is full, writing goes on at the top, and the row after
//! the newest line is cleared as it starts, so it marks where the log ends.
//!
//! Attack: `mutants libs/console/src/boot_log.rs`

use core::num::NonZeroUsize;

use crate::{BACKGROUND, HEIGHT, MARGIN, PALETTE, WIDTH, coverage, glyph, mix};

/// The ink: the palette's light grey, as on the terminal.
const INK: u32 = PALETTE[7];

/// Where the next character of the boot log goes on a screen. It draws
/// through the `pixel` its calls take, which gets the place of a pixel and
/// its color as `0xRRGGBB`.
#[derive(Debug)]
pub struct BootLog {
    columns: usize,
    rows: NonZeroUsize,
    column: usize,
    row: usize,
}

impl BootLog {
    /// The log on a screen of `width` by `height` pixels, unless not even
    /// two rows of one character fit inside its margins.
    #[must_use]
    pub fn new(width: usize, height: usize) -> Option<Self> {
        let inside = |size: usize| size.saturating_sub(2 * MARGIN);
        let columns = inside(width) / WIDTH;
        let rows = NonZeroUsize::new(inside(height) / HEIGHT)?;
        (columns > 0 && rows.get() > 1).then_some(Self {
            columns,
            rows,
            column: 0,
            row: 0,
        })
    }

    /// Clears every row.
    pub fn clear(&self, pixel: &mut impl FnMut(usize, usize, u32)) {
        for row in 0..self.rows.get() {
            self.clear_row(row, pixel);
        }
    }

    /// Draws `bytes`, printable ASCII and newlines. Anything else shows as
    /// `?`, but for a carriage return, which shows nothing.
    pub fn write(&mut self, bytes: &[u8], pixel: &mut impl FnMut(usize, usize, u32)) {
        for &byte in bytes {
            match byte {
                b'\n' => self.newline(pixel),
                b'\r' => {}
                _ => self.put(byte, pixel),
            }
        }
    }

    fn put(&mut self, byte: u8, pixel: &mut impl FnMut(usize, usize, u32)) {
        if self.column == self.columns {
            self.newline(pixel);
        }
        let character = if byte.is_ascii() {
            char::from(byte)
        } else {
            '?'
        };
        let glyph = glyph(character);
        let left = MARGIN.saturating_add(self.column.saturating_mul(WIDTH));
        let top = top(self.row);
        for y in 0..HEIGHT {
            for x in 0..WIDTH {
                let color = mix(BACKGROUND, INK, coverage(glyph, 1, x, y));
                pixel(left.saturating_add(x), top.saturating_add(y), color);
            }
        }
        self.column = self.column.saturating_add(1);
    }

    fn newline(&mut self, pixel: &mut impl FnMut(usize, usize, u32)) {
        self.column = 0;
        self.row = self.next(self.row);
        self.clear_row(self.next(self.row), pixel);
    }

    /// The row after `row`, back to the top after the last.
    fn next(&self, row: usize) -> usize {
        row.saturating_add(1) % self.rows
    }

    fn clear_row(&self, row: usize, pixel: &mut impl FnMut(usize, usize, u32)) {
        let top = top(row);
        for y in 0..HEIGHT {
            for x in 0..self.columns.saturating_mul(WIDTH) {
                pixel(MARGIN.saturating_add(x), top.saturating_add(y), BACKGROUND);
            }
        }
    }
}

/// The first line of pixels of `row`.
const fn top(row: usize) -> usize {
    MARGIN.saturating_add(row.saturating_mul(HEIGHT))
}
