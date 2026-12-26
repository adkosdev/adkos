//! The PL011 UART as the kernel's console, as the firmware left it set up: the kernel only
//! writes bytes to it (the PL011 technical reference manual, 3.3).
//!
//! Attack: none, writes to the UART the Devicetree named

use core::ptr::with_exposed_provenance_mut;

/// The data register.
const DATA: usize = 0;
/// The flag register, and in it the bit set while the transmit queue is full.
const FLAGS: usize = 0x18;
const TRANSMIT_FULL: u32 = 1 << 5;
/// How many times a byte waits for room before it is dropped, so a stopped UART cannot
/// hold the kernel.
const TRIES: u32 = 100_000;

/// A PL011 whose registers are mapped at a virtual address.
#[derive(Debug)]
pub struct Pl011 {
    registers: usize,
}

impl Pl011 {
    /// The PL011 whose 4 KiB of registers the loader mapped at `registers`.
    ///
    /// # Safety
    ///
    /// `registers` must be the virtual address of a PL011's registers, mapped for as long as
    /// the value is used, and nothing else may write to that UART meanwhile.
    pub const unsafe fn new(registers: usize) -> Self {
        Self { registers }
    }

    /// Sends `bytes`, each once the transmit queue has room, or drops it after [`TRIES`].
    pub fn write(&self, bytes: &[u8]) {
        for &byte in bytes {
            if (0..TRIES).any(|_| self.read(FLAGS) & TRANSMIT_FULL == 0) {
                self.write_register(DATA, u32::from(byte));
            }
        }
    }

    fn read(&self, offset: usize) -> u32 {
        let register = with_exposed_provenance_mut::<u32>(self.registers.wrapping_add(offset));
        // SAFETY: `new`'s caller gave the address of a PL011's registers, of which this is one.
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
