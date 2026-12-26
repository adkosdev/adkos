//! The keyboard, serial console and display the kernel hands to `input`,
//! `display` and the shell at boot.
//!
//! Attack: none, grants the keyboard's fixed ports and the serial port
//! `adkos_acpi::spcr`, attacked there, read, and reads only a firmware flag
//! the loader already parsed

use crate::say;
use crate::{DISPLAY, INPUT, Platform, SHELL, SerialPort, process, tpm};

pub(crate) const KEYBOARD_LINE: u8 = 1;
/// The PS/2 controller's data port, and its status port, which takes the
/// controller's commands when written. The ports between them are other
/// devices', such as port B, which can turn off the error interrupts.
pub(crate) const KEYBOARD_PORTS: [u16; 2] = [0x60, 0x64];
/// The 16550 registers `input` reads: data through line status.
const SERIAL_REGISTERS: u16 = 6;

/// Whether the firmware says there is a PS/2 keyboard controller, logged
/// when it says there is none.
pub(crate) fn keyboard_controller(platform: &mut impl Platform) -> bool {
    let keyboard = platform.keyboard_controller();
    if !keyboard {
        say!(platform, "adkos: no ps/2 controller");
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
/// shell the keys and the console. In place of either one `input` does not
/// get, it gets empty ranges of ports, so its handles keep their numbers. The handles that
/// write to the controller, whose commands can reset the machine, are apart
/// from those that read it, for `input` to close them once it has set the
/// controller up.
pub(crate) fn grant<L: crate::lock::Locks>(
    system: &mut process::System<L>,
    keys: process::Object,
    reader: process::Object,
    keyboard: bool,
    serial: Option<SerialPort>,
) {
    use process::{Object, Rights};
    let ports = |(base, count)| Object::Ports { base, count };
    let controller = KEYBOARD_PORTS.map(|port| ports((port, keyboard.into())));
    if keyboard {
        let [data, control] = controller;
        system.register("keyboard", data);
        system.register("keyboard-control", control);
    }
    for rights in [Rights::READ, Rights::WRITE] {
        for port in controller {
            system.grant(INPUT, port, rights);
        }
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

/// The boot framebuffer, unless it reaches registers no program may map.
pub(crate) fn clear_display(
    platform: &mut impl Platform,
    display: Option<process::Display>,
) -> Option<process::Display> {
    let registers = platform.kernel_registers();
    let clear = display.filter(|shown| tpm::apart((shown.base, shown.size), &registers));
    if clear != display {
        say!(platform, "adkos: display refused registers");
    }
    clear
}

/// Hands the display to `display` and returns the shell's text channel to it.
pub(crate) fn screen<L: crate::lock::Locks>(
    system: &mut process::System<L>,
    display: process::Display,
) -> process::Object {
    use process::{Object, Rights};
    let [shown, text] = system.channel();
    system.register("display", Object::Display(display));
    system.grant(SHELL, text, Rights::WRITE);
    system.grant(
        DISPLAY,
        Object::Display(display),
        Rights::MAP.with(Rights::READ),
    );
    system.grant(DISPLAY, Object::Console, Rights::WRITE);
    system.grant(DISPLAY, shown, Rights::READ);
    text
}
