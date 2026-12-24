//! The boot screen: everything written to the console is also drawn on the
//! firmware's framebuffer, from just after the frame allocator is ready
//! until a program maps the framebuffer, so a machine without a serial port
//! shows how far the boot got and why it stopped.
//!
//! [`BootLog`] lays the text out; it is drawn write-only, since reading the
//! framebuffer is slow. Drawing never waits: text that comes while this CPU
//! or another draws, such as an exception's report, reaches only the serial
//! port.
//!
//! Attack: none, writes to the display the loader checked; `BootLog` places
//! the text that programs write

use adkos_bootinfo::{Display, DisplayFormat};
use adkos_console::BootLog;

use crate::sync::SpinLock;

static SCREEN: SpinLock<Option<Screen>> = SpinLock::new(None);

struct Screen {
    log: BootLog,
    window: Window,
}

/// The kernel's mapping of the framebuffer.
struct Window {
    /// The framebuffer's physical start and size, to tell when a program maps it.
    base: u64,
    bytes: u64,
    address: u64,
    stride: usize,
    rgb: bool,
}

/// Starts the boot screen on `display`, mapped at `window` page by page
/// with `map`, which maps one page write-combining. Without a usable
/// display, or when a page cannot be mapped, there is no screen and only the
/// serial port shows the log. A failed mapping leaves the pages it did map.
pub fn start(display: &Display, window: u64, mut map: impl FnMut(u64, u64) -> bool) {
    let bytes = u64::from(display.stride)
        .saturating_mul(u64::from(display.height))
        .saturating_mul(4);
    if !display.is_usable() || bytes > adkos_bootinfo::MAX_FRAMEBUFFER {
        return;
    }
    let Some(log) = BootLog::new(display.width as usize, display.height as usize) else {
        return;
    };
    let window = Window {
        base: display.base,
        bytes,
        address: window,
        stride: display.stride as usize,
        rgb: display.format == DisplayFormat::Rgb as u32,
    };
    let mapped = window
        .pages()
        .all(|(address, physical)| map(address, physical));
    if mapped {
        log.clear(&mut |x, y, color| window.pixel(x, y, color));
        *SCREEN.lock() = Some(Screen { log, window });
    }
}

/// Stops drawing when `physical` to `physical + size` overlaps the
/// framebuffer, which a program now owns, and drops the kernel's mapping
/// with `unmap`, which unmaps one page.
pub fn release(physical: u64, size: u64, mut unmap: impl FnMut(u64) -> bool) {
    let taken = SCREEN.lock().take_if(|screen| {
        physical < screen.window.base.saturating_add(screen.window.bytes)
            && screen.window.base < physical.saturating_add(size)
    });
    if let Some(Screen { window, .. }) = taken {
        for (address, _) in window.pages() {
            unmap(address);
        }
    }
}

/// Draws `bytes`, printable ASCII and newlines, on the boot screen if there
/// is one. Anything else shows as `?`.
pub fn write(bytes: &[u8]) {
    if let Some(Screen { log, window }) = SCREEN
        .try_lock()
        .as_mut()
        .and_then(|screen| screen.as_mut())
    {
        log.write(bytes, &mut |x, y, color| window.pixel(x, y, color));
    }
}

impl Window {
    /// The virtual and physical address of each page.
    fn pages(&self) -> impl Iterator<Item = (u64, u64)> {
        (0..self.bytes.div_ceil(crate::PAGE)).map(|page| {
            let offset = page.saturating_mul(crate::PAGE);
            (
                self.address.saturating_add(offset),
                self.base.saturating_add(offset),
            )
        })
    }

    /// Writes one pixel, given as `0xRRGGBB`, in the framebuffer's order.
    fn pixel(&self, x: usize, y: usize, color: u32) {
        let value = if self.rgb {
            (color & 0xff) << 16 | (color & 0xff00) | (color >> 16 & 0xff)
        } else {
            color
        };
        let offset = y
            .saturating_mul(self.stride)
            .saturating_add(x)
            .saturating_mul(4);
        let address = (self.address as usize).saturating_add(offset);
        // SAFETY: `BootLog` draws only inside the width and height of the mapped framebuffer, `stride` covers each row, and a window is only drawn on before `release` takes it out of `SCREEN` and unmaps it.
        unsafe { core::ptr::with_exposed_provenance_mut::<u32>(address).write_volatile(value) };
    }
}
