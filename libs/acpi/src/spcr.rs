//! The console UART the Serial Port Console Redirection table (SPCR) names: a 16550-compatible
//! UART behind I/O ports or memory-mapped registers, which the kernel writes its log to. Other
//! interface types, such as Arm's PL011, are left to their architecture's layer.
//!
//! Attack: `fuzz acpi_tables`, `mutants libs/acpi/src/spcr.rs`

use super::{Error, PhysicalMemory, array_at, find, u32_at, u64_at};

const INTERFACE_TYPE: usize = 36;
const BASE_ADDRESS: usize = 40;
const INTERRUPT_TYPE: usize = 52;
const IRQ: usize = 53;
const PC_AT_INTERRUPT: u8 = 1;
const PC_AT_LINES: u8 = 16;
const BAUD_RATE: usize = 58;
const REVISION: usize = 8;
/// From revision 3: the UART's input clock in Hz, or 0 for the standard one.
const CLOCK_FREQUENCY: usize = 76;
/// From revision 4: the baud rate in bits per second, which wins over the coded one when not 0.
const PRECISE_BAUD_RATE: usize = 80;
/// The table through the base address, the least that names a UART.
const MINIMUM_LENGTH: usize = 52;
const FULL_16550: u8 = 0x00;
const SUBSET_16550: u8 = 0x01;
/// A 16550-compatible UART; for every type the base address gives the register width.
const GENERIC_16550: u8 = 0x12;
const SYSTEM_MEMORY: u8 = 0;
const SYSTEM_IO: u8 = 1;
const BYTE_ACCESS: u8 = 1;
const DWORD_ACCESS: u8 = 3;
/// The registers the kernel uses, from the data register to the scratch register.
const REGISTERS: u64 = 8;
const PORTS: u64 = 0x1_0000;
/// The input clock of a standard 16550, which divides it by 16.
const STANDARD_CLOCK: u32 = 1_843_200;

/// Where a UART's registers are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UartRegisters {
    /// I/O ports from this one on, one per register.
    Ports(u16),
    /// Memory-mapped registers from this physical address on, `stride` bytes apart, each read
    /// and written with an access of that width.
    Memory { address: u64, stride: u8 },
}

/// A 16550-compatible UART the firmware names as the console. The kernel sets 8 data bits, no
/// parity and one stop bit, whatever the table asks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Uart {
    pub registers: UartRegisters,
    /// The divisor that sets the baud rate the table asks for, or `None` to keep the
    /// firmware's setting.
    pub divisor: Option<u16>,
    /// The PC-AT interrupt line it raises, when the table gives one.
    pub line: Option<u8>,
}

/// The console UART of the SPCR table, or `None` when there is no table or it names no
/// 16550-compatible UART the kernel can reach.
pub fn console_uart(memory: &impl PhysicalMemory, rsdp: u64) -> Result<Option<Uart>, Error> {
    Ok(find(memory, rsdp, *b"SPCR")?.and_then(|(table, _)| parse(table)))
}

fn parse(table: &[u8]) -> Option<Uart> {
    if table.len() < MINIMUM_LENGTH {
        return None;
    }
    let interface = *table.get(INTERFACE_TYPE)?;
    let gas = array_at::<12>(table, BASE_ADDRESS)?;
    let [space, width, _, access, ..] = *gas;
    let address = u64_at(gas, 4);
    if ![FULL_16550, SUBSET_16550, GENERIC_16550].contains(&interface) {
        return None;
    }
    let stride = match (width, access) {
        (32, _) | (0, DWORD_ACCESS) => 4,
        (8, _) | (0, BYTE_ACCESS | 0) => 1,
        _ => return None,
    };
    let end = address.checked_add(REGISTERS.checked_mul(u64::from(stride))?)?;
    let registers = match space {
        SYSTEM_IO if stride == 1 && address != 0 && end <= PORTS => {
            UartRegisters::Ports(u16::try_from(address).ok()?)
        }
        SYSTEM_MEMORY if address != 0 => UartRegisters::Memory { address, stride },
        _ => return None,
    };
    let line = table
        .get(IRQ)
        .copied()
        .filter(|&irq| irq < PC_AT_LINES)
        .filter(|_| {
            table
                .get(INTERRUPT_TYPE)
                .is_some_and(|kind| kind & PC_AT_INTERRUPT != 0)
        });
    Some(Uart {
        registers,
        divisor: divisor(table),
        line,
    })
}

/// The divisor of the baud rate the table asks for, from the UART clock it gives or the
/// standard one.
fn divisor(table: &[u8]) -> Option<u16> {
    let revision = *table.get(REVISION)?;
    let precise = Some(u32_at(table, PRECISE_BAUD_RATE)).filter(|&baud| revision >= 4 && baud != 0);
    let baud = match precise {
        Some(baud) => baud,
        None => match table.get(BAUD_RATE)? {
            3 => 9_600,
            4 => 19_200,
            6 => 57_600,
            7 => 115_200,
            _ => return None,
        },
    };
    let clock = Some(u32_at(table, CLOCK_FREQUENCY))
        .filter(|&clock| revision >= 3 && clock != 0)
        .unwrap_or(STANDARD_CLOCK);
    u16::try_from(clock.checked_div(baud.checked_mul(16)?)?)
        .ok()
        .filter(|&divisor| divisor != 0)
}
