//! Attack: none, drives the processor or firmware state it set up itself

use core::arch::asm;

use adkos_acpi::FadtPort;
use adkos_bytes::le;

#[derive(Debug, Clone, Copy)]
pub struct Port(u16);

impl Port {
    pub const unsafe fn new(number: u16) -> Self {
        Self(number)
    }

    /// The port of a register that the machine's FADT names.
    pub fn of_firmware(port: FadtPort) -> Self {
        // SAFETY: the firmware gives this port to the register the kernel uses it as.
        unsafe { Self::new(port.number()) }
    }

    pub fn write(self, value: u8) {
        // SAFETY: `Port::new` callers vouch that the port is safe to access.
        unsafe {
            asm!("out dx, al", in("dx") self.0, in("al") value, options(nomem, nostack, preserves_flags));
        }
    }

    pub fn read(self) -> u8 {
        let value;
        // SAFETY: `Port::new` callers vouch that the port is safe to access.
        unsafe {
            asm!("in al, dx", out("al") value, in("dx") self.0, options(nomem, nostack, preserves_flags));
        }
        value
    }

    pub fn read_sized(self, width: u8) -> u32 {
        match width {
            1 => u32::from(self.read()),
            2 => {
                let value: u16;
                // SAFETY: `Port::new` callers vouch that the port is safe to access.
                unsafe {
                    asm!("in ax, dx", out("ax") value, in("dx") self.0, options(nomem, nostack, preserves_flags));
                }
                u32::from(value)
            }
            _ => self.read_wide(),
        }
    }

    pub fn write_sized(self, width: u8, value: u32) {
        match width {
            1 => self.write(value.to_le_bytes()[0]),
            2 => {
                let value = le::u16([value.to_le_bytes()[0], value.to_le_bytes()[1]]);
                // SAFETY: `Port::new` callers vouch that the port is safe to access.
                unsafe {
                    asm!("out dx, ax", in("dx") self.0, in("ax") value, options(nomem, nostack, preserves_flags));
                }
            }
            _ => {
                // SAFETY: `Port::new` callers vouch that the port is safe to access.
                unsafe {
                    asm!("out dx, eax", in("dx") self.0, in("eax") value, options(nomem, nostack, preserves_flags));
                }
            }
        }
    }

    pub fn read_wide(self) -> u32 {
        let value;
        // SAFETY: `Port::new` callers vouch that the port is safe to access.
        unsafe {
            asm!("in eax, dx", out("eax") value, in("dx") self.0, options(nomem, nostack, preserves_flags));
        }
        value
    }
}
