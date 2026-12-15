//! The console: the 16550-compatible UART the firmware's SPCR table names, behind I/O ports or
//! memory-mapped registers in the physical window. Without one nothing is sent, and no UART is
//! probed at a fixed address; only an image built for the boot scenarios falls back to the
//! UART QEMU places at port `0x3f8`, for a machine without ACPI.
//!
//! Ports (1): the console UART's, as the SPCR table or the scenario fallback names them.
//!
//! Attack: none, drives the processor or firmware state it set up itself
//!
//! Size: at most 141 code lines

use core::fmt;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};

use adkos_acpi::spcr::{Uart, UartRegisters};
use adkos_bootinfo::MINIMUM_PHYSICAL_WINDOW;

use super::port::Port;

const DATA: u64 = 0;
const INTERRUPTS: u64 = 1;
const FIFO: u64 = 2;
const LINE_CONTROL: u64 = 3;
const MODEM_CONTROL: u64 = 4;
const LINE_STATUS: u64 = 5;
const SCRATCH: u64 = 7;
const TRANSMIT_EMPTY: u8 = 1 << 5;
const DIVISOR_LATCH: u8 = 1 << 7;
const EIGHT_BITS_NO_PARITY_ONE_STOP: u8 = 0b11;
const FIFO_ENABLE_AND_CLEAR: u8 = 0b111;
const DATA_TERMINAL_READY_AND_REQUEST_TO_SEND_AND_OUT2: u8 = 0b1011;
const RECEIVED_DATA: u8 = 1;
/// A byte written to the scratch register and read back to find the UART.
const PROBE: u8 = 0x5a;
/// How long to wait for the transmitter before dropping a byte, so a UART
/// that never empties cannot stop the kernel.
const SEND_TRIES: u32 = 100_000;
/// The register span a memory-mapped UART may take, at its widest stride.
const REGISTERS_SPAN: u64 = 8 * 4;
/// The UART QEMU places on a PC, which only scenario images fall back to.
#[cfg(feature = "scenarios")]
const SCENARIO_PORT: u16 = 0x3f8;
#[cfg(feature = "scenarios")]
const SCENARIO_LINE: u8 = 4;

const NONE: u8 = 0;
const PORTS: u8 = 1;
const BYTES: u8 = 2;
const DWORDS: u8 = 3;

/// How the console's registers are reached: [`NONE`], [`PORTS`], or memory with byte
/// ([`BYTES`]) or dword ([`DWORDS`]) registers.
static KIND: AtomicU8 = AtomicU8::new(NONE);
/// The first port, or the virtual address of the first register.
static BASE: AtomicU64 = AtomicU64::new(0);
/// Set when the UART did not answer when it was configured, or its transmitter
/// never emptied: nothing is sent to it again.
static ABSENT: AtomicBool = AtomicBool::new(false);

/// The console, as [`Serial::start`] chose it.
#[derive(Debug, Clone, Copy)]
pub struct Serial;

impl Serial {
    /// The console; until [`Serial::start`] runs, what is written reaches only the boot log and
    /// the screen.
    pub fn console() -> Self {
        Self
    }

    /// Uses `uart` as the console from now on, or, without one, the scenario UART in an image
    /// built for the boot scenarios; returns the UART used, if one answers.
    pub fn start(uart: Option<Uart>, physical_offset: u64) -> Option<Uart> {
        #[cfg(feature = "scenarios")]
        let uart = uart.or(Some(Uart {
            registers: UartRegisters::Ports(SCENARIO_PORT),
            divisor: Some(1),
            line: Some(SCENARIO_LINE),
        }));
        let uart = uart?;
        let (kind, base) = match uart.registers {
            UartRegisters::Ports(port) => (PORTS, u64::from(port)),
            UartRegisters::Memory { address, stride } => {
                let reachable = address
                    .checked_add(REGISTERS_SPAN)
                    .is_some_and(|end| end <= MINIMUM_PHYSICAL_WINDOW);
                if !reachable {
                    return None;
                }
                let kind = if stride == 4 { DWORDS } else { BYTES };
                (kind, physical_offset.saturating_add(address))
            }
        };
        BASE.store(base, Ordering::Relaxed);
        KIND.store(kind, Ordering::Relaxed);
        configure(uart.divisor).then_some(uart)
    }

    pub fn write_bytes(bytes: &[u8]) {
        crate::log::record(bytes);
        for &byte in bytes {
            if byte == b'\n' {
                send(b'\r');
            }
            send(byte);
        }
        crate::screen::write(bytes);
    }
}

impl fmt::Write for Serial {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        Self::write_bytes(text.as_bytes());
        Ok(())
    }
}

/// Finds the UART through its scratch register and sets it up: the baud rate `divisor` asks for
/// with 8 bits, no parity and one stop bit, or the firmware's setting, and an interrupt for each
/// byte received. Returns whether it answered.
fn configure(divisor: Option<u16>) -> bool {
    write(SCRATCH, PROBE);
    if read(SCRATCH) != PROBE {
        ABSENT.store(true, Ordering::Relaxed);
        return false;
    }
    write(INTERRUPTS, 0);
    if let Some(divisor) = divisor {
        let [low, high] = divisor.to_le_bytes();
        write(LINE_CONTROL, DIVISOR_LATCH);
        write(DATA, low);
        write(INTERRUPTS, high);
        write(LINE_CONTROL, EIGHT_BITS_NO_PARITY_ONE_STOP);
    }
    write(FIFO, FIFO_ENABLE_AND_CLEAR);
    write(
        MODEM_CONTROL,
        DATA_TERMINAL_READY_AND_REQUEST_TO_SEND_AND_OUT2,
    );
    write(INTERRUPTS, RECEIVED_DATA);
    true
}

fn send(byte: u8) {
    if KIND.load(Ordering::Relaxed) == NONE || ABSENT.load(Ordering::Relaxed) {
        return;
    }
    for _ in 0..SEND_TRIES {
        if read(LINE_STATUS) & TRANSMIT_EMPTY != 0 {
            write(DATA, byte);
            return;
        }
        core::hint::spin_loop();
    }
    ABSENT.store(true, Ordering::Relaxed);
}

fn write(register: u64, value: u8) {
    let base = BASE.load(Ordering::Relaxed);
    match KIND.load(Ordering::Relaxed) {
        PORTS => port(base, register).write(value),
        // SAFETY: `start` checked that the UART's registers lie in the physical window, and only this driver reaches them.
        BYTES => unsafe { memory::<u8>(base, register).write_volatile(value) },
        // SAFETY: as above, with dword registers.
        DWORDS => unsafe { memory::<u32>(base, register).write_volatile(u32::from(value)) },
        _ => {}
    }
}

fn read(register: u64) -> u8 {
    let base = BASE.load(Ordering::Relaxed);
    match KIND.load(Ordering::Relaxed) {
        PORTS => port(base, register).read(),
        // SAFETY: as in `write`.
        BYTES => unsafe { memory::<u8>(base, register).read_volatile() },
        // SAFETY: as in `write`; a 16550's registers are 8 bits wide in the low byte.
        DWORDS => unsafe { memory::<u32>(base, register).read_volatile() }.to_le_bytes()[0],
        _ => 0,
    }
}

fn port(base: u64, register: u64) -> Port {
    let number = u16::try_from(base.saturating_add(register)).unwrap_or(u16::MAX);
    // SAFETY: the SPCR table, or the scenario fallback, names these ports as the console UART's, and only this driver reaches them.
    unsafe { Port::new(number) }
}

fn memory<T>(base: u64, register: u64) -> *mut T {
    let offset = register.saturating_mul(size_of::<T>() as u64);
    core::ptr::with_exposed_provenance_mut(base.saturating_add(offset) as usize)
}
