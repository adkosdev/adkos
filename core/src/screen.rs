//! The boot screen: everything written to the console is also drawn on the
//! firmware's framebuffer, from just after the frame allocator is ready
//! until a program maps the framebuffer, so a machine without a serial port
//! shows how far the boot got and why it stopped.
//!
//! Text is drawn with the terminal font, write-only (reading the framebuffer
//! is slow): when the last row is full, writing goes on at the top, and the
//! row after the newest line is cleared as it starts, so it marks where the
//! log ends. Drawing never waits: text that comes while this CPU or another
//! draws, such as an exception's report, reaches only the serial port.
//!
//! Attack: pending AUD-3, logic moved to pure functions with host tests and
//! Miri
//!
//! Size: at most 137 code lines

use adkos_bootinfo::{Display, DisplayFormat};
use adkos_console::{BACKGROUND, HEIGHT, MARGIN, PALETTE, WIDTH, coverage, glyph, mix};

use crate::sync::SpinLock;

/// The ink: the palette's light grey, as on the terminal.
const INK: u32 = PALETTE[7];

static SCREEN: SpinLock<Option<Screen>> = SpinLock::new(None);

struct Screen {
    /// The framebuffer's physical start and size, to tell when a program maps it.
    base: u64,
    bytes: u64,
    /// The kernel's mapping of the framebuffer.
    window: usize,
    stride: usize,
    rgb: bool,
    columns: usize,
    rows: usize,
    column: usize,
    row: usize,
}

/// Starts the boot screen on `display`, mapped at `window` page by page
/// with `map`, which maps one page uncached. Without a usable display, or
/// when a page cannot be mapped, there is no screen and only the serial
/// port shows the log. A failed mapping leaves the pages it did map.
pub fn start(display: &Display, window: u64, mut map: impl FnMut(u64, u64) -> bool) {
    let rgb = display.format == DisplayFormat::Rgb as u32;
    let bytes = u64::from(display.stride)
        .saturating_mul(u64::from(display.height))
        .saturating_mul(4);
    if !display.is_usable() || bytes > adkos_bootinfo::MAX_FRAMEBUFFER {
        return;
    }
    let pages = bytes.div_ceil(crate::PAGE);
    let mapped = (0..pages).all(|page| {
        let offset = page.saturating_mul(crate::PAGE);
        map(
            window.saturating_add(offset),
            display.base.saturating_add(offset),
        )
    });
    if !mapped {
        return;
    }
    let inside = |size: u32| (size as usize).saturating_sub(2 * MARGIN);
    let mut screen = Screen {
        base: display.base,
        bytes,
        window: window as usize,
        stride: display.stride as usize,
        rgb,
        columns: inside(display.width) / WIDTH,
        rows: inside(display.height) / HEIGHT,
        column: 0,
        row: 0,
    };
    if screen.columns == 0 || screen.rows < 2 {
        return;
    }
    for row in 0..screen.rows {
        screen.clear_row(row);
    }
    *SCREEN.lock() = Some(screen);
}

/// Stops drawing when `physical` to `physical + size` overlaps the
/// framebuffer: a program now owns it.
pub fn release(physical: u64, size: u64) {
    let mut screen = SCREEN.lock();
    let overlaps = screen.as_ref().is_some_and(|screen| {
        physical < screen.base.saturating_add(screen.bytes)
            && screen.base < physical.saturating_add(size)
    });
    if overlaps {
        *screen = None;
    }
}

/// Draws `bytes`, printable ASCII and newlines, on the boot screen if there
/// is one. Anything else shows as `?`.
pub fn write(bytes: &[u8]) {
    if let Some(screen) = SCREEN
        .try_lock()
        .as_mut()
        .and_then(|screen| screen.as_mut())
    {
        for &byte in bytes {
            screen.put(byte);
        }
    }
}

impl Screen {
    fn put(&mut self, byte: u8) {
        match byte {
            b'\n' => self.newline(),
            b'\r' => {}
            _ => {
                if self.column == self.columns {
                    self.newline();
                }
                let character = if byte.is_ascii_graphic() || byte == b' ' {
                    char::from(byte)
                } else {
                    '?'
                };
                self.draw(glyph(character));
                self.column = self.column.saturating_add(1);
            }
        }
    }

    fn newline(&mut self) {
        self.column = 0;
        self.row = self.next(self.row);
        self.clear_row(self.next(self.row));
    }

    /// The row after `row`, back to the top after the last.
    fn next(&self, row: usize) -> usize {
        row.saturating_add(1).checked_rem(self.rows).unwrap_or(0)
    }

    fn draw(&mut self, glyph: u8) {
        let left = MARGIN.saturating_add(self.column.saturating_mul(WIDTH));
        let top = MARGIN.saturating_add(self.row.saturating_mul(HEIGHT));
        for y in 0..HEIGHT {
            for x in 0..WIDTH {
                let color = mix(BACKGROUND, INK, coverage(glyph, 1, x, y));
                self.pixel(left.saturating_add(x), top.saturating_add(y), color);
            }
        }
    }

    fn clear_row(&mut self, row: usize) {
        let top = MARGIN.saturating_add(row.saturating_mul(HEIGHT));
        let width = self.columns.saturating_mul(WIDTH);
        for y in 0..HEIGHT {
            for x in 0..width {
                self.pixel(MARGIN.saturating_add(x), top.saturating_add(y), BACKGROUND);
            }
        }
    }

    /// Writes one pixel, given as `0xRRGGBB`, in the framebuffer's order.
    fn pixel(&mut self, x: usize, y: usize, color: u32) {
        let value = if self.rgb {
            (color & 0xff) << 16 | (color & 0xff00) | (color >> 16 & 0xff)
        } else {
            color
        };
        let offset = y
            .saturating_mul(self.stride)
            .saturating_add(x)
            .saturating_mul(4);
        let pixel =
            core::ptr::with_exposed_provenance_mut::<u32>(self.window.saturating_add(offset));
        // SAFETY: `x` and `y` lie inside the grid, which fits the width and height of the mapped framebuffer, and `stride` covers each row.
        unsafe { pixel.write_volatile(value) };
    }
}
