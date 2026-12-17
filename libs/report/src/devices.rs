//! The PCI functions a boot log lists, the driver each got, and what the
//! base offers for those it did not drive.
//!
//! Attack: none, formats values the system measured itself into the test-mode
//! report

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::records::{self, DmaOnlyInTestMode};

/// A PCI function as the kernel's log lines describe it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device<'a> {
    /// `bus:device.function`, in hex.
    pub address: &'a str,
    /// `vendor:device`, in hex.
    pub ids: &'a str,
    /// The class and subclass, as `class=` gives them.
    pub class: u16,
    /// The driver the kernel gave it, if any.
    pub driver: Option<&'a str>,
    /// Whether the driver's device was left off, as test mode does to disks.
    pub off: bool,
    /// Whether the IOMMU gave it a domain of its own, when it has a driver.
    pub isolated: Option<bool>,
    /// `test-only` when only test mode let it reach memory, `refused` when
    /// nothing did, `None` otherwise.
    pub dma: Option<&'static str>,
}

impl Device<'_> {
    /// The value of its `[devices]` field: ids, class, kind, driver and,
    /// when it has one, its isolation and DMA.
    #[must_use]
    pub fn describe(&self) -> String {
        let mut value = format!(
            "{} class={:04x} kind={} driver={}",
            self.ids,
            self.class,
            kind(self.class).0,
            self.driver.unwrap_or("none")
        );
        if self.off {
            value.push_str(" off");
        }
        if let Some(isolated) = self.isolated {
            value.push_str(if isolated {
                " isolated=yes"
            } else {
                " isolated=no"
            });
        }
        if let Some(dma) = self.dma {
            value.push_str(" dma=");
            value.push_str(dma);
        }
        value
    }

    /// The value of its `[missing]` field: its kind and what the base offers
    /// for it, or `None` when it has a driver or needs none.
    #[must_use]
    pub fn missing(&self) -> Option<String> {
        if self.driver.is_some() {
            return None;
        }
        let (name, support) = kind(self.class);
        Some(format!("{name}: {}", support.text()?))
    }
}

/// What the base offers for a kind of device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Support {
    /// A base driver serves the class's standard interface (AHCI, `NVMe`,
    /// xHCI); the class alone does not say whether the device has it.
    Base,
    /// An open standard whose base driver is planned (roadmap item 20).
    Planned,
    /// No open standard: a vendor's or the community's capsule drives it.
    Capsule,
    /// A display: the firmware's framebuffer shows it, a capsule accelerates it.
    Framebuffer,
    /// An interface of the old PC that the base leaves out.
    Legacy,
    /// Nothing needs a driver: bridges, memory controllers, platform parts.
    NotNeeded,
    /// A class the table does not know.
    Unknown,
}

impl Support {
    /// What a report says of a device of this support without a driver, or
    /// `None` for one that needs none.
    #[must_use]
    pub const fn text(self) -> Option<&'static str> {
        Some(match self {
            Self::Base => "a base driver serves its standard interface but was not started for it",
            Self::Planned => "open standard, base driver planned (roadmap item 20)",
            Self::Capsule => "no open standard, needs a vendor or community capsule",
            Self::Framebuffer => {
                "shown through the firmware framebuffer, acceleration needs a capsule"
            }
            Self::Legacy => "legacy interface the base leaves out",
            Self::Unknown => "class unknown to the report",
            Self::NotNeeded => return None,
        })
    }
}

/// The kind of device of the PCI class and subclass `class` and what the
/// base offers for it.
#[must_use]
pub const fn kind(class: u16) -> (&'static str, Support) {
    match class {
        0x0101 => ("ide", Support::Legacy),
        0x0104 => ("raid", Support::Capsule),
        0x0107 => ("sas", Support::Capsule),
        0x0106 => ("sata", Support::Base),
        0x0108 => ("nvme", Support::Base),
        0x0200 => ("ethernet", Support::Capsule),
        0x0280 => ("wireless", Support::Capsule),
        0x0300 => ("display", Support::Framebuffer),
        0x0302 | 0x0380 => ("gpu", Support::Capsule),
        0x0401 | 0x0480 => ("multimedia", Support::Capsule),
        0x0403 => ("hd-audio", Support::Planned),
        0x0805 => ("sd-card", Support::Planned),
        0x0c03 => ("usb", Support::Base),
        0x0c05 => ("smbus", Support::NotNeeded),
        0x0d11 => ("bluetooth", Support::Capsule),
        0x0b40 => ("coprocessor", Support::Capsule),
        _ => match class >> 8 {
            0x05 => ("memory", Support::NotNeeded),
            0x06 => ("bridge", Support::NotNeeded),
            0x07 | 0x08 | 0x10 | 0x11 | 0x13 => ("platform", Support::NotNeeded),
            _ => ("other", Support::Unknown),
        },
    }
}

/// Whether `key` is a PCI address as the log gives it: `bb:dd.f`, in
/// lowercase hex.
#[must_use]
pub fn is_address(key: &str) -> bool {
    let hex = |part: &str| {
        part.bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
    };
    match key
        .split_once(':')
        .map(|(bus, rest)| (bus, rest.split_once('.')))
    {
        Some((bus, Some((device, function)))) => {
            bus.len() == 2
                && device.len() == 2
                && function.len() == 1
                && hex(bus)
                && hex(device)
                && hex(function)
        }
        _ => false,
    }
}

/// The PCI functions the kernel's own lines in `log` list, in order, with
/// the driver, isolation and DMA its later lines give each.
#[must_use]
pub fn devices(log: &str) -> Vec<Device<'_>> {
    let mut found: Vec<Device<'_>> = log.lines().filter_map(listed).collect();
    for line in log.lines() {
        if let Some((address, driver, isolated)) = driven(line)
            && let Some(device) = found.iter_mut().find(|device| device.address == address)
        {
            device.driver = Some(driver);
            device.off = isolated.is_none();
            device.isolated = isolated;
        }
        if let Some(address) = line.strip_prefix("adkos: dma refused for ") {
            mark_dma(&mut found, address, "refused");
        }
    }
    for record in records::all::<DmaOnlyInTestMode>(log) {
        mark_dma(&mut found, &record.device.to_string(), "test-only");
    }
    found
}

/// Gives the device at `address`, if listed, its `dma`.
fn mark_dma(found: &mut [Device<'_>], address: &str, dma: &'static str) {
    if let Some(device) = found.iter_mut().find(|device| device.address == address) {
        device.dma = Some(dma);
    }
}

/// The device an `adkos: pci <address> <ids> class=<class>` line lists.
fn listed(line: &str) -> Option<Device<'_>> {
    let mut words = line.strip_prefix("adkos: pci ")?.split(' ');
    let (address, ids) = (words.next()?, words.next()?);
    let class = u16::from_str_radix(words.next()?.strip_prefix("class=")?, 16).ok()?;
    is_address(address).then_some(Device {
        address,
        ids,
        class,
        driver: None,
        off: false,
        isolated: None,
        dma: None,
    })
}

/// The address, driver and isolation that a driver line gives:
/// `adkos: driver <name> for <address> process=<id> isolated=<yes|no>`,
/// or `adkos: driver <name> for <address> off` without isolation.
fn driven(line: &str) -> Option<(&str, &str, Option<bool>)> {
    let (driver, rest) = line.strip_prefix("adkos: driver ")?.split_once(" for ")?;
    let (address, rest) = rest.split_once(' ')?;
    if rest == "off" {
        return Some((address, driver, None));
    }
    let isolated = rest
        .split(' ')
        .find_map(|word| word.strip_prefix("isolated="))?;
    Some((address, driver, Some(isolated == "yes")))
}
