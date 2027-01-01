//! The console: the 16550-compatible UART the firmware's SPCR table names, behind I/O ports or
//! memory-mapped registers in the physical window. Without one nothing is sent, and no UART is
//! probed at a fixed address; only an image built for the boot scenarios falls back to the
//! UART QEMU places at port `0x3f8`, for a machine without ACPI.
//!
//! Ports (1): the console UART's, as the SPCR table or the scenario fallback names them.
//!
//! Attack: none, drives the processor or firmware state it set up itself

use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};

use adkos_acpi::spcr::{Uart, UartRegisters};
use adkos_bootinfo::MINIMUM_PHYSICAL_WINDOW;

use super::Arch;
use super::port::Port;
use crate::arch::EarlyConsole;
use crate::registers::Mmio;

const DATA: usize = 0;
const INTERRUPTS: usize = 1;
const FIFO: usize = 2;
const LINE_CONTROL: usize = 3;
const MODEM_CONTROL: usize = 4;
const LINE_STATUS: usize = 5;
const SCRATCH: usize = 7;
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
const REGISTERS_SPAN: u64 = 4 * REGISTERS as u64;
/// How many registers a UART has.
const REGISTERS: usize = 8;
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

impl EarlyConsole for Arch {
    /// Uses `uart` as the console from now on, or, without one, the scenario UART in an image
    /// built for the boot scenarios; returns the UART used, if one answers.
    fn start_console(uart: Option<Uart>, physical_offset: u64) -> Option<Uart> {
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

    /// Sends `bytes` to the UART, each `\n` as `\r\n`.
    fn write_console(bytes: &[u8]) {
        for &byte in bytes {
            if byte == b'\n' {
                send(b'\r');
            }
            send(byte);
        }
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

fn write(register: usize, value: u8) {
    let base = BASE.load(Ordering::Relaxed);
    match KIND.load(Ordering::Relaxed) {
        PORTS => port(base, register).write(value),
        BYTES => memory(base, 1).write(register, value),
        DWORDS => memory(base, 4).write(register.saturating_mul(4), u32::from(value)),
        _ => {}
    }
}

fn read(register: usize) -> u8 {
    let base = BASE.load(Ordering::Relaxed);
    match KIND.load(Ordering::Relaxed) {
        PORTS => port(base, register).read(),
        BYTES => memory(base, 1).read(register),
        DWORDS => memory(base, 4).read::<u32>(register.saturating_mul(4)) as u8,
        _ => 0,
    }
}

fn port(base: u64, register: usize) -> Port {
    let number = u16::try_from(base.saturating_add(register as u64)).unwrap_or(u16::MAX);
    // SAFETY: the SPCR table, or the scenario fallback, names these ports as the console UART's, and only this driver reaches them.
    unsafe { Port::new(number) }
}

/// The registers of a memory-mapped UART, one every `stride` bytes.
fn memory(base: u64, stride: usize) -> Mmio {
    // SAFETY: `start_console` checked that they lie in the physical window, and its caller that they are on no memory.
    unsafe { Mmio::at(base as usize, stride.saturating_mul(REGISTERS)) }
}
