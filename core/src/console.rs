//! The console UART: the one the ACPI SPCR table names, refused when its registers lie where
//! no firmware registers may, and the scenario fallback otherwise; what the kernel keeps from
//! drivers while it writes its log there; and [`Serial`], which writes each line to the boot
//! log, that UART and the screen.
//!
//! Attack: none, places what `adkos_acpi::spcr`, attacked there, reads from the firmware's table

use adkos_kernel::logged;
use core::fmt::{self, Write};

use adkos_acpi::spcr::{Uart, UartRegisters};
use adkos_acpi::uart_may_have_ports;
use adkos_bootinfo::{BootInfo, MemoryRegion};
use adkos_kernel::SerialPort;

use crate::arch::{Arch, EarlyConsole};
use crate::boot_info::slice;
use crate::pc::{Firmware, Machine};
use crate::{registers, sync};

/// The registers the kernel uses, from the data register to the scratch register.
const REGISTERS: u16 = 8;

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
    let usable = named.filter(|uart| may_hold(&firmware, info.acpi_rsdp, uart.registers));
    let used = Arch::start_console(usable, info.physical_offset);
    *CONSOLE.lock() = used;
    (named, used)
}

/// Whether the UART's registers lie where a UART's may: [`registers::allowed`] for memory-mapped
/// ones and [`uart_may_have_ports`] for ports.
fn may_hold(firmware: &Firmware<'_>, rsdp: u64, uart: UartRegisters) -> bool {
    match uart {
        UartRegisters::Ports(base) => {
            uart_may_have_ports(firmware, rsdp, (base, REGISTERS)) == Ok(true)
        }
        UartRegisters::Memory { address, stride } => {
            let size = u64::from(stride).saturating_mul(REGISTERS.into());
            registers::allowed(firmware.memory, address, size)
        }
    }
}

/// Logs the console UART: where it is and where it came from, or why there is none.
pub fn log(machine: &mut Machine, (named, used): (Option<Uart>, Option<Uart>)) {
    let from = if named.is_some() { "spcr" } else { "scenario" };
    logged(match used.map(|uart| uart.registers) {
        Some(UartRegisters::Ports(port)) => {
            writeln!(machine, "adkos: console uart ports={port:#x} from={from}")
        }
        Some(UartRegisters::Memory { address, stride }) => writeln!(
            machine,
            "adkos: console uart memory={address:#x} stride={stride} from={from}"
        ),
        None if named.is_some() => writeln!(machine, "adkos: console uart refused from=spcr"),
        None => writeln!(machine, "adkos: console uart none"),
    });
}

/// The console's memory-mapped registers, which no driver may map.
pub fn registers() -> Option<(u64, u64)> {
    match (*CONSOLE.lock())?.registers {
        UartRegisters::Memory { address, stride } => {
            Some((address, u64::from(stride).saturating_mul(REGISTERS.into())))
        }
        UartRegisters::Ports(_) => None,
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

/// The console for addresses of the kernel, which reach the screen only in
/// test mode: whoever looks at a machine in use need not see them.
#[derive(Debug, Clone, Copy)]
pub struct Addresses;

impl fmt::Write for Addresses {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        crate::log::record(text.as_bytes());
        Arch::write_console(text.as_bytes());
        if crate::stop::stays_stopped() {
            crate::screen::write(text.as_bytes());
        }
        Ok(())
    }
}
