//! The TPM the kernel hands to `users`: its register page and the pages of
//! its CRB command and response buffers, checked against the memory map.
//!
//! Attack: `kernel/src/tpm.rs::buffers_far_over_the_largest_are_refused`,
//! `kernel/src/tpm.rs::refuses_buffers_in_memory_the_kernel_hands_out_or_too_large`

use alloc::vec::Vec;
use core::fmt;

use adkos_bootinfo::{MemoryKind, MemoryRegion};

use crate::pci::PHYSICAL_END;
use crate::process::Object;

const PAGE: u64 = 0x1000;
/// The CRB control area, from its request register to the response
/// buffer's address.
pub const CONTROL_SIZE: u64 = 0x30;
/// A buffer's size, low and high address registers in the control area.
const COMMAND: [u64; 3] = [0x18, 0x1c, 0x20];
const RESPONSE: [u64; 3] = [0x24, 0x28, 0x2c];
/// The largest buffer handed out, in pages.
const MAX_BUFFER_PAGES: u64 = 4;
/// A TPM response header, the smallest useful buffer.
const HEADER: u64 = 10;
/// The first MiB, the legacy area of a PC, where no TPM keeps registers or buffers.
const LOW_MEMORY: u64 = 1 << 20;
const SHIFT_CONTROL: u32 = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Interface {
    /// The TIS FIFO registers.
    Fifo,
    /// A CRB with locality registers in front of its control area and its
    /// buffers in the same page.
    Crb,
    /// A CRB the firmware starts through ACPI, as AMD's firmware TPMs are:
    /// no locality registers, buffers anywhere, and the start register
    /// alone runs a command.
    AcpiStart,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tpm {
    /// The FIFO registers or the CRB control area.
    pub control: u64,
    pub interface: Interface,
    /// The pages of a CRB's command and response buffers.
    pub buffers: Option<[(u64, u64); 2]>,
}

impl Tpm {
    /// The TPM at `control`. A standard CRB's buffers are its register page,
    /// where `users` checks them after taking its locality; a CRB started
    /// through ACPI has its control area read with `read` (offset from
    /// `control` to a 32-bit register), and is refused when the control area
    /// is not aligned or it or the buffers fall outside what [`pages`] allows. So is any other TPM
    /// whose register page does.
    pub fn new(
        control: u64,
        interface: Interface,
        memory: &[MemoryRegion],
        mut read: impl FnMut(u64) -> u32,
    ) -> Result<Self, &'static str> {
        let mut tpm = Self {
            control,
            interface,
            buffers: None,
        };
        if interface != Interface::AcpiStart && pages(memory, tpm.page(), PAGE).is_none() {
            return Err("control");
        }
        if interface == Interface::Fifo {
            return Ok(tpm);
        }
        if interface == Interface::Crb {
            tpm.buffers = Some([(tpm.page(), PAGE); 2]);
            return Ok(tpm);
        }
        let one_page = pages(memory, control, CONTROL_SIZE).is_some_and(|(_, bytes)| bytes == PAGE);
        if !one_page || !control.is_multiple_of(4) {
            return Err("control");
        }
        let mut buffer = |[size, low, high]: [u64; 3]| {
            let address = u64::from(read(low)) | u64::from(read(high)) << 32;
            pages(memory, address, u64::from(read(size)))
        };
        let command = buffer(COMMAND).ok_or("command")?;
        let response = buffer(RESPONSE).ok_or("response")?;
        tpm.buffers = Some([command, response]);
        Ok(tpm)
    }

    #[must_use]
    pub fn page(&self) -> u64 {
        self.control & !(PAGE - 1)
    }

    /// Whether its register page and its buffers, which ACPI names, keep clear
    /// of `blocks`, the kernel's registers and the framebuffer, and its buffers
    /// outside that page also of `chipset`, the space where the page itself
    /// belongs.
    #[must_use]
    pub fn clear_of(&self, blocks: &[(u64, u64)], chipset: &[(u64, u64)]) -> bool {
        let own = (self.page(), PAGE);
        let buffers = self.buffers.into_iter().flatten();
        let mut outside = buffers.clone().filter(|&pages| pages != own);
        core::iter::once(own)
            .chain(buffers)
            .all(|pages| apart(pages, blocks))
            && outside.all(|pages| apart(pages, chipset))
    }

    /// Its register page, then the pages of a CRB's command and response
    /// buffers, as `users` gets them.
    #[must_use]
    pub fn registers(&self) -> Vec<Object> {
        let buffers = self.buffers.into_iter().flatten();
        core::iter::once((self.page(), PAGE))
            .chain(buffers)
            .map(|(base, size)| Object::Registers { base, size })
            .collect()
    }

    /// What `users` starts with (`adkos_user::tpm` reads it): 1 for a FIFO, 2 for a CRB and 3 for a CRB
    /// started through ACPI, with the control area's offset in its page from
    /// bit 16.
    #[must_use]
    pub fn argument(&self) -> u64 {
        let kind = match self.interface {
            Interface::Fifo => 1,
            Interface::Crb => 2,
            Interface::AcpiStart => 3,
        };
        kind | (self.control % PAGE) << SHIFT_CONTROL
    }
}

/// Whether the whole pages at `start` share none with any range of `taken`.
pub(crate) fn apart((start, bytes): (u64, u64), taken: &[(u64, u64)]) -> bool {
    taken.iter().all(|&(base, size)| {
        base.saturating_add(size.max(PAGE)) <= start || start.saturating_add(bytes) <= base
    })
}

/// The whole pages holding `size` bytes at `address`, if they may be handed
/// to a service: a TPM response header at least, at most four pages, above
/// the first MiB and below the addresses a page table entry can hold, and only
/// firmware-reserved memory or addresses outside the memory map, never memory the kernel or the
/// firmware's runtime services use.
#[must_use]
pub fn pages(memory: &[MemoryRegion], address: u64, size: u64) -> Option<(u64, u64)> {
    let start = address & !(PAGE - 1);
    let end = address.checked_add(size)?.checked_next_multiple_of(PAGE)?;
    let bytes = end.saturating_sub(start);
    let allowed = memory.iter().all(|region| {
        let overlaps = region.start < end && start < region.end();
        let reserved = matches!(
            region.kind,
            MemoryKind::Reserved | MemoryKind::AcpiNonVolatile
        );
        !overlaps || reserved
    });
    (size >= HEADER
        && end <= PHYSICAL_END
        && bytes <= MAX_BUFFER_PAGES * PAGE
        && start >= LOW_MEMORY
        && allowed)
        .then_some((start, bytes))
}

impl fmt::Display for Tpm {
    fn fmt(&self, out: &mut fmt::Formatter) -> fmt::Result {
        let name = match self.interface {
            Interface::Fifo => "fifo",
            Interface::Crb => "crb",
            Interface::AcpiStart => "crb-acpi",
        };
        write!(out, "interface={name} control={:#x}", self.control)?;
        if let Some([command, response]) = self.buffers {
            write!(out, " command={:#x} response={:#x}", command.0, response.0)?;
        }
        Ok(())
    }
}

/// Why no TPM is handed to `users`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Missing {
    /// The firmware lists none, as when its firmware TPM is turned off.
    NoTable,
    /// The firmware's table cannot be read.
    Unreadable,
    /// The table names an interface the kernel does not drive.
    Unsupported { start_method: u32, control: u64 },
    /// A TPM whose register page, control area or buffers are not handed out.
    Refused(&'static str),
}

impl fmt::Display for Missing {
    fn fmt(&self, out: &mut fmt::Formatter) -> fmt::Result {
        out.write_str("interface=none ")?;
        match *self {
            Self::NoTable => out.write_str("table=no"),
            Self::Unreadable => out.write_str("table=unreadable"),
            Self::Unsupported {
                start_method,
                control,
            } => write!(out, "start-method={start_method} control={control:#x}"),
            Self::Refused(part) => write!(out, "refused={part}"),
        }
    }
}

/// The TPM line of the boot log and of `sys`.
#[derive(Debug)]
pub struct Status<'a>(pub &'a Result<Tpm, Missing>);

impl fmt::Display for Status<'_> {
    fn fmt(&self, out: &mut fmt::Formatter) -> fmt::Result {
        match self.0 {
            Ok(tpm) => tpm.fmt(out),
            Err(missing) => missing.fmt(out),
        }
    }
}

/// The TPM's line in the boot log, a record that `adkos_report::records`
/// reads back as [`adkos_report::records::Tpm`].
#[derive(Debug)]
pub struct Line<'a>(pub &'a Result<Tpm, Missing>);

impl fmt::Display for Line<'_> {
    fn fmt(&self, out: &mut fmt::Formatter) -> fmt::Result {
        write!(out, "adkos: tpm {}", Status(self.0))
    }
}

#[cfg(test)]
mod tests {
    use adkos_bytes::le;

    use super::*;

    const CHIPSET: [(u64, u64); 1] = [(0xfec0_0000, 0x140_0000)];
    const RESERVED: u64 = 0xdd85_8000;
    const MEMORY: [MemoryRegion; 2] = [
        MemoryRegion {
            start: 0x10_0000,
            pages: 0x100,
            kind: MemoryKind::Usable,
        },
        MemoryRegion {
            start: RESERVED,
            pages: 8,
            kind: MemoryKind::Reserved,
        },
    ];

    /// A control area naming a command buffer at `command` and a response
    /// buffer at `response`, each of `size` bytes.
    fn control(command: u64, response: u64, size: u32) -> impl FnMut(u64) -> u32 {
        let word = |value: u64, high: bool| {
            let bytes = value.to_le_bytes();
            let half = if high { &bytes[4..] } else { &bytes[..4] };
            le::u32(half.try_into().unwrap())
        };
        move |offset| match offset {
            0x18 | 0x24 => size,
            0x1c => word(command, false),
            0x20 => word(command, true),
            0x28 => word(response, false),
            _ => word(response, true),
        }
    }

    #[test]
    fn hands_out_an_amd_firmware_tpm_with_buffers_in_reserved_memory() {
        let read = control(RESERVED, RESERVED + 0x4000, 0xf80);
        let tpm = Tpm::new(0xfd21_0510, Interface::AcpiStart, &MEMORY, read).unwrap();
        let buffers = [(RESERVED, PAGE), (RESERVED + 0x4000, PAGE)];
        assert_eq!(tpm.buffers, Some(buffers));
        assert_eq!(tpm.page(), 0xfd21_0000);
        assert!(tpm.clear_of(&[], &CHIPSET));
        assert!(!tpm.clear_of(&[(RESERVED + 0x4ff0, 0x10)], &[]));
        assert!(!tpm.clear_of(&[], &[(RESERVED + 0x4ff0, 0x10)]));
        assert!(!tpm.clear_of(&[(0xfd21_0000, 0x10)], &[]));
        assert!(tpm.clear_of(&[], &[(0xfd21_0000, 0x10)]));
        assert_eq!(tpm.argument(), 0x510_0003);
        assert_eq!(
            alloc::format!("{tpm}"),
            "interface=crb-acpi control=0xfd210510 command=0xdd858000 response=0xdd85c000"
        );
    }

    #[test]
    fn buffers_far_over_the_largest_are_refused() {
        let reserved = [MemoryRegion {
            start: RESERVED,
            pages: MAX_BUFFER_PAGES * 100,
            kind: MemoryKind::Reserved,
        }];
        let largest = MAX_BUFFER_PAGES * PAGE;
        assert_eq!(
            pages(&reserved, RESERVED, largest),
            Some((RESERVED, largest))
        );
        for size in [largest + 1, largest * 10, u64::from(u32::MAX), u64::MAX] {
            assert_eq!(pages(&reserved, RESERVED, size), None, "{size:#x}");
        }
    }

    #[test]
    fn refuses_buffers_in_memory_the_kernel_hands_out_or_too_large() {
        let refused = |command, size| {
            let read = control(command, RESERVED, size);
            Tpm::new(0xfd21_0510, Interface::AcpiStart, &MEMORY, read)
        };
        assert_eq!(refused(0x10_0000, 0x1000), Err("command"));
        assert_eq!(refused(0x0f_f800, 0x1000), Err("command"));
        assert_eq!(refused(RESERVED, 0x5000), Err("command"));
        assert_eq!(refused(RESERVED, 4), Err("command"));
        assert_eq!(refused(u64::MAX - 8, 0x100), Err("command"));
        assert_eq!(refused((1 << 52) + 0x10_0000, 0x1000), Err("command"));
        let read = control(RESERVED, RESERVED, 0x100);
        let in_usable = Tpm::new(0x10_0040, Interface::AcpiStart, &MEMORY, read);
        assert_eq!(in_usable, Err("control"));
        let read = control(RESERVED, RESERVED, 0x100);
        let across_pages = Tpm::new(0xfd21_0fe0, Interface::AcpiStart, &MEMORY, read);
        assert_eq!(across_pages, Err("control"));
        let misaligned = Tpm::new(
            0xfd21_0511,
            Interface::AcpiStart,
            &MEMORY,
            |_| unreachable!(),
        );
        assert_eq!(misaligned, Err("control"));
        let read = control(0xfed4_0080, 0xfed4_0080, 0xf80);
        let standard = Tpm::new(0xfed4_0040, Interface::AcpiStart, &MEMORY, read).unwrap();
        assert!(standard.clear_of(&[], &CHIPSET));
        assert!(!standard.clear_of(&[(0xfed0_0000, 0x10_0000)], &CHIPSET));
        let read = control(RESERVED, RESERVED, 0xf80);
        let messages = Tpm::new(0xfee0_1344, Interface::AcpiStart, &MEMORY, read).unwrap();
        assert!(!messages.clear_of(&[(0xfee0_0000, 0x10_0000)], &CHIPSET));
        let read = control(0xfec0_0000, RESERVED, 0xf80);
        let elsewhere = Tpm::new(0xfed7_0040, Interface::AcpiStart, &MEMORY, read).unwrap();
        assert!(!elsewhere.clear_of(&[], &CHIPSET));
    }

    #[test]
    fn keeps_a_standard_crb_s_buffers_in_its_register_page() {
        let unread = |_| unreachable!();
        let tpm = Tpm::new(0xfed4_0040, Interface::Crb, &MEMORY, unread).unwrap();
        assert_eq!(tpm.buffers, Some([(0xfed4_0000, PAGE); 2]));
        assert_eq!(tpm.argument(), 0x40_0002);
        assert!(tpm.clear_of(&[], &CHIPSET));
        let missing = Err(Missing::Unsupported {
            start_method: 2,
            control: 0xfd21_0510,
        });
        assert_eq!(
            alloc::format!("{}", Status(&missing)),
            "interface=none start-method=2 control=0xfd210510"
        );
        let fifo = Tpm::new(0xfed4_0000, Interface::Fifo, &MEMORY, |_| 0).unwrap();
        for interface in [Interface::Fifo, Interface::Crb] {
            for on_memory in [0x10_0000, 0x1f_f040, LOW_MEMORY - PAGE, u64::MAX] {
                let refused = Tpm::new(on_memory, interface, &MEMORY, unread);
                assert_eq!(refused, Err("control"), "{on_memory:#x}");
            }
        }
        assert_eq!((fifo.buffers, fifo.argument()), (None, 1));
        let shown = alloc::format!("{}", Status(&Ok(fifo)));
        assert_eq!(shown, "interface=fifo control=0xfed40000");
    }

    #[test]
    fn the_report_reads_back_the_interface_of_every_tpm_line() {
        use adkos_report::records::{self, Record, TpmInterface};
        let unread = |_| unreachable!();
        let tpm = |interface| Tpm::new(0xfed4_0040, interface, &MEMORY, unread);
        let read = control(RESERVED, RESERVED + 0x4000, 0xf80);
        let amd = Tpm::new(0xfd21_0510, Interface::AcpiStart, &MEMORY, read);
        let missing = [
            Missing::NoTable,
            Missing::Unreadable,
            Missing::Refused("registers"),
            Missing::Unsupported {
                start_method: 2,
                control: 1,
            },
        ];
        let lines = [
            (Ok(tpm(Interface::Fifo).unwrap()), TpmInterface::Fifo),
            (Ok(tpm(Interface::Crb).unwrap()), TpmInterface::Crb),
            (Ok(amd.unwrap()), TpmInterface::CrbAcpi),
        ]
        .into_iter()
        .chain(missing.map(|missing| (Err(missing), TpmInterface::None)));
        for (status, interface) in lines {
            let line = alloc::format!("{}", Line(&status));
            assert_eq!(
                records::Tpm::read(&line),
                Some(records::Tpm { interface }),
                "{line}"
            );
        }
    }

    #[test]
    fn only_a_machine_without_a_table_lists_no_tpm() {
        let lists_none = |status: Result<Tpm, Missing>| {
            let log = alloc::format!("adkos: idle\n{}\nadkos: idle\n", Line(&status));
            adkos_report::lists_no_tpm(&log)
        };
        assert!(lists_none(Err(Missing::NoTable)));
        assert!(!lists_none(Err(Missing::Unreadable)));
        assert!(!lists_none(Err(Missing::Refused("registers"))));
        let unsupported = Missing::Unsupported {
            start_method: 2,
            control: 1,
        };
        assert!(!lists_none(Err(unsupported)));
        let fifo = Tpm::new(0xfed4_0040, Interface::Fifo, &MEMORY, |_| unreachable!());
        assert!(!lists_none(Ok(fifo.unwrap())));
        assert!(!adkos_report::lists_no_tpm(""));
    }
}
