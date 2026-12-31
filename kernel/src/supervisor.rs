//! Which drivers and services the kernel starts again when they are killed,
//! how many times, and what a driver may do with its DMA.
//!
//! Attack: none, the kernel's own list of what it starts

use crate::lock::Locks;
use crate::process::Rights;
use crate::{ANSWERS, Driven, Mode, USERS, is_usb, process};

pub const DRIVER_RESTARTS: u8 = 3;
/// In test mode `selftest` crashes an `xhci` and the service [`ANSWERS`] ten
/// times each, to time how long they take to come back.
const TEST_RESTARTS: u8 = 13;
const _: () = assert!(TEST_RESTARTS as usize >= adkos_report::REPETITIONS);

/// How many times the kernel restarts `id` after it is killed. `users`
/// counts wrong disk secrets and owner proofs in its memory, so a restart
/// would give back the attempts a crash made it forget: it is never
/// restarted, and its accounts stay closed until the next boot.
fn restarts(id: u32, mode: Mode) -> u8 {
    match mode {
        _ if id == USERS => 0,
        Mode::SelfTest if id == ANSWERS || is_usb(id) => TEST_RESTARTS,
        _ => DRIVER_RESTARTS,
    }
}

/// Has every driver and service started again when it is killed, with bus
/// mastering of its device off in between.
pub fn supervise<L: Locks>(
    system: &mut process::System<L>,
    drivers: &[(u32, &str)],
    hardware: &[Driven],
    mode: Mode,
) {
    for &(id, _) in drivers {
        let device = hardware
            .iter()
            .find(|entry| entry.0 == id)
            .map(|entry| entry.2);
        system.supervise(id, device, restarts(id, mode));
    }
}

/// The rights of a driver over its DMA. In test mode it may also read the DMA of
/// its device that the IOMMU blocked, to show that the IOMMU does block it.
pub(crate) fn dma_rights(mode: Mode) -> Rights {
    match mode {
        Mode::SelfTest => Rights::MAP.with(Rights::READ),
        _ => Rights::MAP,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{FILES, MORE_USB, SERVICE, USB, lock};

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
        supervise(&mut system, &started, &hardware, Mode::Normal);
        for (id, restarted, device) in [
            (USERS, None, None),
            (FILES, Some((1, DRIVER_RESTARTS)), None),
            (USB, Some((1, DRIVER_RESTARTS)), Some(controller)),
        ] {
            assert_eq!(system.device(id), device);
            assert_eq!(system.restart(id, true), restarted);
        }
        supervise(&mut system, &started, &hardware, Mode::SelfTest);
        assert_eq!(system.restart(USB, true), Some((1, TEST_RESTARTS)));
        assert_eq!(system.restart(FILES, true), Some((1, DRIVER_RESTARTS)));
        for id in [ANSWERS, MORE_USB.start] {
            assert_eq!(restarts(id, Mode::SelfTest), TEST_RESTARTS);
            assert_eq!(restarts(id, Mode::Normal), DRIVER_RESTARTS);
        }
        assert_eq!(system.restart(USERS, true), None);
    }

    #[test]
    fn only_test_mode_lets_a_driver_read_the_dma_that_was_blocked() {
        let read = Rights::MAP.with(Rights::READ);
        assert_eq!(dma_rights(Mode::SelfTest), read);
        assert_ne!(read, Rights::MAP);
        for mode in [Mode::Normal, Mode::Install, Mode::Closed] {
            assert_eq!(dma_rights(mode), Rights::MAP);
        }
    }
}
