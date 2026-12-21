//! The console UART: the one the ACPI SPCR table names, refused when its registers lie where
//! no firmware registers may, and the scenario fallback otherwise; what the kernel keeps from
//! drivers while it writes its log there; and [`Serial`], which writes each line to the boot
//! log, that UART and the screen.
//!
//! Attack: none, places what `adkos_acpi::spcr`, attacked there, reads from the firmware's table

use core::fmt::{self, Write};

use adkos_acpi::registers::may_hold_registers;
use adkos_acpi::spcr::{Uart, UartRegisters};
use adkos_bootinfo::{BootInfo, MINIMUM_PHYSICAL_WINDOW, MemoryKind, MemoryRegion};
use adkos_kernel::SerialPort;

use crate::arch::{Arch, EarlyConsole};
use crate::{Firmware, Machine, slice, sync};

/// The I/O ports of a 16550, which no driver may be granted while it is the console.
const PORTS: u16 = 8;
/// The registers the kernel uses, from the data register to the scratch register.
const REGISTERS: u64 = 8;

/// The console UART, if one answered.
static CONSOLE: sync::SpinLock<Option<Uart>> = sync::SpinLock::new(None);

/// Uses the UART the SPCR table names as the console when its registers lie on no memory, or
/// the scenario fallback; returns the UART the table named and the one that answered.
pub fn start(info: &BootInfo) -> (Option<Uart>, Option<Uart>) {
    let memory = slice::<MemoryRegion>(info.memory_map);
    let firmware = Firmware {
        physical_offset: info.physical_offset,
        memory,
    };
    let named = adkos_acpi::spcr::console_uart(&firmware, info.acpi_rsdp)
        .ok()
        .flatten();
    let usable = named.filter(|uart| may_hold(memory, uart.registers));
    let used = Arch::start_console(usable, info.physical_offset);
    *CONSOLE.lock() = used;
    (named, used)
}

/// Whether memory-mapped registers lie where firmware registers may, as ECAM regions must: in
/// the physical window, above the first MiB and outside every range of `memory` that is not
/// reserved, such as RAM or the kernel's image.
fn may_hold(memory: &[MemoryRegion], registers: UartRegisters) -> bool {
    let UartRegisters::Memory { address, stride } = registers else {
        return true;
    };
    let end = address.saturating_add(u64::from(stride).saturating_mul(REGISTERS));
    let memory = memory
        .iter()
        .filter(|range| range.kind != MemoryKind::Reserved)
        .map(|range| (range.start, range.end()));
    may_hold_registers(address, end, MINIMUM_PHYSICAL_WINDOW, memory)
}

/// Logs the console UART: where it is and where it came from, or why there is none.
pub fn log(machine: &mut Machine, (named, used): (Option<Uart>, Option<Uart>)) {
    let from = if named.is_some() { "spcr" } else { "scenario" };
    let _ = match used.map(|uart| uart.registers) {
        Some(UartRegisters::Ports(port)) => {
            writeln!(machine, "adkos: console uart ports={port:#x} from={from}")
        }
        Some(UartRegisters::Memory { address, stride }) => writeln!(
            machine,
            "adkos: console uart memory={address:#x} stride={stride} from={from}"
        ),
        None if named.is_some() => writeln!(machine, "adkos: console uart refused from=spcr"),
        None => writeln!(machine, "adkos: console uart none"),
    };
}

/// The console's memory-mapped registers, which no driver may map.
pub fn registers() -> Option<(u64, u64)> {
    match (*CONSOLE.lock())?.registers {
        UartRegisters::Memory { address, stride } => {
            Some((address, u64::from(stride).saturating_mul(REGISTERS)))
        }
        UartRegisters::Ports(_) => None,
    }
}

/// The console's I/O ports, which no driver may be granted.
pub fn ports() -> Option<(u16, u16)> {
    match (*CONSOLE.lock())?.registers {
        UartRegisters::Ports(base) => Some((base, PORTS)),
        UartRegisters::Memory { .. } => None,
    }
}

/// The console the kernel reads keys from in test mode: a UART behind ports with a PC-AT line.
pub fn serial_port() -> Option<SerialPort> {
    match *CONSOLE.lock() {
        Some(Uart {
            registers: UartRegisters::Ports(base),
            line: Some(line),
            ..
        }) => Some(SerialPort { base, line }),
        _ => None,
    }
}

/// The kernel's console: the boot log, the UART [`start`] chose and the
/// screen.
#[derive(Debug, Clone, Copy)]
pub struct Serial;

impl Serial {
    /// The console; until [`start`] runs, what is written reaches only the
    /// boot log and the screen.
    pub fn console() -> Self {
        Self
    }

    /// Writes `bytes` to the boot log, the console UART and the screen.
    pub fn write_bytes(bytes: &[u8]) {
        crate::log::record(bytes);
        Arch::write_console(bytes);
        crate::screen::write(bytes);
    }
}

impl fmt::Write for Serial {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        Self::write_bytes(text.as_bytes());
        Ok(())
    }
}
