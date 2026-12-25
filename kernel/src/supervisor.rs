//! Which drivers and services the kernel starts again when they are killed,
//! and how many times.
//!
//! Attack: none, the kernel's own list of what it starts

use crate::lock::Locks;
use crate::{Driven, USERS, process};

pub const DRIVER_RESTARTS: u8 = 3;

/// How many times the kernel restarts `id` after it is killed. `users`
/// counts wrong disk secrets and owner proofs in its memory, so a restart
/// would give back the attempts a crash made it forget: it is never
/// restarted, and its accounts stay closed until the next boot.
pub const fn restarts(id: u32) -> u8 {
    if id == USERS { 0 } else { DRIVER_RESTARTS }
}

/// Has every driver and service started again when it is killed, with bus
/// mastering of its device off in between.
pub fn supervise<L: Locks>(
    system: &mut process::System<L>,
    drivers: &[(u32, &str)],
    hardware: &[Driven],
) {
    for &(id, _) in drivers {
        let device = hardware
            .iter()
            .find(|entry| entry.0 == id)
            .map(|entry| entry.2);
        system.supervise(id, device, restarts(id));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FILES, SERVICE, USB, lock};

    #[test]
    fn a_killed_users_is_not_restarted_but_drivers_with_their_device_and_services_are() {
        let controller = process::Pci {
            bus: 0,
            device: 4,
            function: 0,
            vendor: 0x1b36,
            id: 0x000d,
            class: crate::pci::USB_CLASS,
        };
        let mut system = process::System::<lock::host::Host>::new();
        let started = [(USERS, "users"), (FILES, "files"), (USB, "xhci")];
        for (id, _) in started {
            system.create(id, SERVICE);
        }
        let hardware = [(USB, process::Object::Console, controller)];
        supervise(&mut system, &started, &hardware);
        for (id, restarted, device) in [
            (USERS, None, None),
            (FILES, Some((1, DRIVER_RESTARTS)), None),
            (USB, Some((1, DRIVER_RESTARTS)), Some(controller)),
        ] {
            assert_eq!(system.device(id), device);
            assert_eq!(system.restart(id, true), restarted);
        }
    }
}
