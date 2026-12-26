//! The PL011 UART as the kernel's console, as the firmware left it set up: the kernel only
//! writes bytes to it (the PL011 technical reference manual, 3.3).
//!
//! Attack: none, writes to the UART the Devicetree named

use core::cell::Cell;
use core::ptr::with_exposed_provenance_mut;
use core::sync::atomic::{AtomicUsize, Ordering};

/// The data register.
const DATA: usize = 0;
/// The flag register, and in it the bit set while the transmit queue is full.
const FLAGS: usize = 0x18;
const TRANSMIT_FULL: u32 = 1 << 5;
/// How many times a byte waits for room before it and every byte after it are dropped, so a
/// stopped UART cannot hold the kernel.
const TRIES: u32 = 100_000;

/// The virtual address of the console's registers once [`Pl011::console`] took them, for the
/// panic handler; 0 before.
static CONSOLE: AtomicUsize = AtomicUsize::new(0);

/// A PL011 whose registers are mapped at a virtual address.
#[derive(Debug)]
pub struct Pl011 {
    registers: usize,
    /// Set once a byte found no room in time: the UART is taken for stopped.
    stopped: Cell<bool>,
}

impl Pl011 {
    /// The console, the PL011 whose 4 KiB of registers the loader mapped at `registers` in its
    /// physical window; the caller checked with `crate::registers::allowed` that they are on no
    /// memory the firmware lists, so the loader mapped them as device memory. Only the first
    /// call gives one, so no two values write to the UART at once.
    pub fn console(registers: u64) -> Option<Self> {
        let registers = usize::try_from(registers)
            .ok()
            .filter(|&address| address != 0)?;
        CONSOLE
            .compare_exchange(0, registers, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
            .then(|| Self::at(registers))
    }

    /// The console again, for the panic handler: the kernel runs on one CPU and stops after
    /// the panic's line, so its writes do not interleave with another value's.
    pub fn taken() -> Option<Self> {
        let registers = CONSOLE.load(Ordering::Relaxed);
        (registers != 0).then(|| Self::at(registers))
    }

    const fn at(registers: usize) -> Self {
        Self {
            registers,
            stopped: Cell::new(false),
        }
    }

    /// Sends `bytes`, each once the transmit queue has room; after [`TRIES`] waits for one
    /// byte, drops it and everything written after it.
    pub fn write(&self, bytes: &[u8]) {
        for &byte in bytes {
            if self.stopped.get() {
                return;
            }
            if (0..TRIES).any(|_| self.read(FLAGS) & TRANSMIT_FULL == 0) {
                self.write_register(DATA, u32::from(byte));
            } else {
                self.stopped.set(true);
            }
        }
    }

    fn read(&self, offset: usize) -> u32 {
        let register = with_exposed_provenance_mut::<u32>(self.registers.wrapping_add(offset));
        // SAFETY: `console` took the address of a PL011's registers, checked by its caller and
        // mapped as device memory, of which this is one.
        unsafe { register.read_volatile() }
    }

    fn write_register(&self, offset: usize, value: u32) {
        let register = with_exposed_provenance_mut::<u32>(self.registers.wrapping_add(offset));
        // SAFETY: as in `read`.
        unsafe { register.write_volatile(value) }
    }
}

impl core::fmt::Write for &Pl011 {
    fn write_str(&mut self, text: &str) -> core::fmt::Result {
        Pl011::write(self, text.as_bytes());
        Ok(())
    }
}
