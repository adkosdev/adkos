//! The keyboard and serial console the kernel hands to `input` and the
//! shell at boot.
//!
//! Attack: none, grants the keyboard's fixed ports and the serial port
//! `adkos_acpi::spcr`, attacked there, read, and reads only a firmware flag
//! the loader already parsed
//!
//! Size: at most 60 code lines

use crate::{INPUT, Platform, SHELL, SerialPort, process};

pub(crate) const KEYBOARD_LINE: u8 = 1;
pub(crate) const KEYBOARD_PORTS: (u16, u16) = (0x60, 5);
/// The 16550 registers `input` reads: data through line status.
const SERIAL_REGISTERS: u16 = 6;

/// Whether the firmware says there is a PS/2 keyboard controller, logged
/// when it says there is none.
pub(crate) fn keyboard_controller(platform: &mut impl Platform) -> bool {
    let keyboard = platform.keyboard_controller();
    if !keyboard {
        let _ = writeln!(platform, "adkos: no ps/2 controller");
    }
    keyboard
}

/// Grants the shell the channel on which `selftest` says it is done, and
/// returns its other end.
pub(crate) fn shell_waits<L: crate::lock::Locks>(
    system: &mut process::System<L>,
) -> process::Object {
    let [done, finished] = system.channel();
    system.grant(SHELL, finished, process::Rights::READ);
    done
}

/// Grants `input` the PS/2 keyboard controller when the machine has one,
/// and the serial port the SPCR table names when it is a console, and the
/// shell the keys and the
/// console. In place of either one `input` does not get, it gets an empty
/// range of ports, so its handles keep their numbers.
pub(crate) fn grant<L: crate::lock::Locks>(
    system: &mut process::System<L>,
    keys: process::Object,
    reader: process::Object,
    keyboard: bool,
    serial: Option<SerialPort>,
) {
    use process::{Object, Rights};
    let both = Rights::READ.with(Rights::WRITE);
    let ports = |(base, count)| Object::Ports { base, count };
    if keyboard {
        let keyboard = ports(KEYBOARD_PORTS);
        system.register("keyboard", keyboard);
        system.grant(INPUT, keyboard, both);
    } else {
        system.grant(INPUT, ports((KEYBOARD_PORTS.0, 0)), both);
    }
    if let Some(port) = serial {
        let serial = ports((port.base, SERIAL_REGISTERS));
        system.register("serial", serial);
        system.grant(INPUT, serial, Rights::READ);
    } else {
        system.grant(INPUT, ports((0, 0)), Rights::READ);
    }
    system.grant(INPUT, keys, Rights::WRITE);
    system.grant(SHELL, reader, Rights::READ);
    system.grant(SHELL, Object::Console, Rights::ALL);
    system.grant(SHELL, Object::Namespace, Rights::READ);
    system.grant(SHELL, Object::Launcher, Rights::WRITE);
}
