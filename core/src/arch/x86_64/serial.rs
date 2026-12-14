//! Attack: none, drives the processor or firmware state it set up itself
//!
//! Size: at most 88 code lines

use core::fmt;
use core::sync::atomic::{AtomicBool, Ordering};

use super::port::Port;

const COM1: u16 = 0x3f8;
const TRANSMIT_EMPTY: u8 = 1 << 5;
const DIVISOR_LATCH: u8 = 1 << 7;
const EIGHT_BITS_NO_PARITY_ONE_STOP: u8 = 0b11;
const BAUD_115200_DIVISOR: u8 = 1;
const FIFO_ENABLE_AND_CLEAR: u8 = 0b111;
const DATA_TERMINAL_READY_AND_REQUEST_TO_SEND_AND_OUT2: u8 = 0b1011;
const RECEIVED_DATA: u8 = 1;
/// A byte written to the scratch register and read back to find the UART.
const PROBE: u8 = 0x5a;
/// How long to wait for the transmitter before dropping a byte, so a port
/// that never empties cannot stop the kernel.
const SEND_TRIES: u32 = 100_000;

/// Set when COM1 did not answer when it was configured, or its transmitter
/// never emptied: nothing is sent to it again. Until then every byte is sent,
/// so the earliest messages still reach a port that exists.
static ABSENT: AtomicBool = AtomicBool::new(false);

#[derive(Debug)]
pub struct Serial {
    data: Port,
    interrupts: Port,
    fifo: Port,
    line_control: Port,
    modem_control: Port,
    line_status: Port,
    scratch: Port,
}

impl Serial {
    pub fn com1() -> Self {
        let serial = Self::attach();
        serial.configure();
        serial
    }

    pub fn attach() -> Self {
        // SAFETY: COM1 registers are only reached through this driver; writes to an absent port are ignored.
        let port = |offset: u16| unsafe { Port::new(COM1.saturating_add(offset)) };
        Self {
            data: port(0),
            interrupts: port(1),
            fifo: port(2),
            line_control: port(3),
            modem_control: port(4),
            line_status: port(5),
            scratch: port(7),
        }
    }

    fn configure(&self) {
        self.scratch.write(PROBE);
        if self.scratch.read() != PROBE {
            ABSENT.store(true, Ordering::Relaxed);
            return;
        }
        self.interrupts.write(0);
        self.line_control.write(DIVISOR_LATCH);
        self.data.write(BAUD_115200_DIVISOR);
        self.interrupts.write(0);
        self.line_control.write(EIGHT_BITS_NO_PARITY_ONE_STOP);
        self.fifo.write(FIFO_ENABLE_AND_CLEAR);
        self.modem_control
            .write(DATA_TERMINAL_READY_AND_REQUEST_TO_SEND_AND_OUT2);
        self.interrupts.write(RECEIVED_DATA);
    }

    pub fn write_bytes(&self, bytes: &[u8]) {
        crate::log::record(bytes);
        for &byte in bytes {
            if byte == b'\n' {
                self.send(b'\r');
            }
            self.send(byte);
        }
        crate::screen::write(bytes);
    }

    fn send(&self, byte: u8) {
        if ABSENT.load(Ordering::Relaxed) {
            return;
        }
        for _ in 0..SEND_TRIES {
            if self.line_status.read() & TRANSMIT_EMPTY != 0 {
                self.data.write(byte);
                return;
            }
            core::hint::spin_loop();
        }
        ABSENT.store(true, Ordering::Relaxed);
    }
}

impl fmt::Write for Serial {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        self.write_bytes(text.as_bytes());
        Ok(())
    }
}
