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
    /// The class, subclass and programming interface, as `class=` gives them.
    pub class: u32,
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
            self.class >> 8,
            self.kind().0,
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
        let (name, support) = self.kind();
        let text = support.text()?;
        Some(if support == Support::Unknown {
            format!("{name}: {text} ({:06x})", self.class)
        } else {
            format!("{name}: {text}")
        })
    }

    /// Its kind, by its class, and what the base offers for it: for a
    /// hypervisor's device by its ids, as its class says nothing of the
    /// interface it speaks, and for any other by its class.
    fn kind(&self) -> (&'static str, Support) {
        let (name, support) = kind(self.class);
        (name, hypervisor(self.ids).unwrap_or(support))
    }
}

/// What the base offers for a kind of device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Support {
    /// A base driver serves its interface (AHCI, `NVMe`, xHCI).
    Base,
    /// A virtio disk or network card, which a base driver serves through the
    /// modern interface alone; its ids do not say whether it has it.
    Virtio,
    /// An open standard whose base driver is planned (roadmap item 20).
    Planned,
    /// A hypervisor's own device, whose base driver is planned (roadmap item 16).
    Hypervisor,
    /// No open standard: a vendor's or the community's capsule drives it.
    Capsule,
    /// A display: the firmware's framebuffer shows it, a capsule accelerates it.
    Framebuffer,
    /// An interface of the old PC that the base leaves out.
    Legacy,
    /// Nothing needs a driver: bridges, memory controllers, platform parts.
    NotNeeded,
    /// A class or interface the table does not know.
    Unknown,
}

impl Support {
    /// What a report says of a device of this support without a driver, or
    /// `None` for one that needs none.
    #[must_use]
    pub const fn text(self) -> Option<&'static str> {
        Some(match self {
            Self::Base => "a base driver serves its interface but was not started for it",
            Self::Virtio => {
                "a base driver serves its modern virtio interface but was not started for it"
            }
            Self::Planned => "open standard, base driver planned (roadmap item 20)",
            Self::Hypervisor => "hypervisor device, base driver planned (roadmap item 16)",
            Self::Capsule => "no open standard, needs a vendor or community capsule",
            Self::Framebuffer => {
                "shown through the firmware framebuffer, acceleration needs a capsule"
            }
            Self::Legacy => "legacy interface the base leaves out",
            Self::Unknown => "class or interface unknown to the report",
            Self::NotNeeded => return None,
        })
    }
}

/// The kind of device of the PCI class, subclass and programming interface
/// `class` and what the base offers for it (PCI Code and ID Assignment
/// Specification, "Class Codes").
#[must_use]
pub const fn kind(class: u32) -> (&'static str, Support) {
    let interface = class & 0xff;
    match class >> 8 {
        0x0101 => ("ide", Support::Legacy),
        0x0104 => ("raid", Support::Capsule),
        0x0107 => ("sas", Support::Capsule),
        0x0106 => ("sata", sata(interface)),
        0x0108 if interface == 0x02 => ("nvme", Support::Base),
        0x0108 => ("nvme", Support::Unknown),
        0x0109 => ("ufs", ufs(interface)),
        0x0200 if interface == 0x00 => ("ethernet", Support::Capsule),
        0x0200 => ("ethernet", Support::Unknown),
        0x0280 => ("wireless", Support::Capsule),
        0x0300 => ("display", Support::Framebuffer),
        0x0302 | 0x0380 => ("gpu", Support::Capsule),
        0x0401 | 0x0480 => ("multimedia", Support::Capsule),
        0x0403 => ("hd-audio", Support::Planned),
        0x0805 => ("sd-card", Support::Planned),
        0x0c03 => ("usb", usb(interface)),
        0x0c05 => ("smbus", Support::NotNeeded),
        0x0d11 => ("bluetooth", Support::Capsule),
        0x0b40 => ("coprocessor", Support::Capsule),
        _ => match class >> 16 {
            0x05 => ("memory", Support::NotNeeded),
            0x06 => ("bridge", Support::NotNeeded),
            0x07 | 0x08 | 0x10 | 0x11 | 0x13 => ("platform", Support::NotNeeded),
            _ => ("other", Support::Unknown),
        },
    }
}

/// What the base offers for a SATA controller: AHCI, or a vendor's own.
const fn sata(interface: u32) -> Support {
    match interface {
        0x00 => Support::Capsule,
        0x01 => Support::Base,
        _ => Support::Unknown,
    }
}

/// What the base offers for a UFS controller: UFSHCI, or a vendor's own.
const fn ufs(interface: u32) -> Support {
    match interface {
        0x00 => Support::Capsule,
        0x01 => Support::Planned,
        _ => Support::Unknown,
    }
}

/// What the base offers for a USB controller: UHCI, OHCI or EHCI, xHCI, a
/// USB4 host interface, or a USB device rather than a host.
const fn usb(interface: u32) -> Support {
    match interface {
        0x00 | 0x10 | 0x20 => Support::Legacy,
        0x30 => Support::Base,
        0x40 => Support::Planned,
        0xfe => Support::NotNeeded,
        _ => Support::Unknown,
    }
}

/// What the base offers for the hypervisor's device of the PCI ids `ids`, or
/// `None` for any other: the virtio devices the base drives or plans, `VMware`'s
/// network card and disk controller, and the network cards of AWS, Azure and
/// Google Cloud.
fn hypervisor(ids: &str) -> Option<Support> {
    let (vendor, device) = ids.split_once(':')?;
    let device = u16::from_str_radix(device, 16).ok()?;
    match (vendor, device) {
        ("1af4", 0x1000 | 0x1001 | 0x1041 | 0x1042) => Some(Support::Virtio),
        ("1af4", 0x1003 | 0x1043 | 0x1052) => Some(Support::Planned),
        ("1af4", 0x1002 | 0x1005 | 0x1044 | 0x1045 | 0x1050 | 0x1053 | 0x1057)
        | ("15ad", 0x07b0 | 0x07c0)
        | ("1d0f", 0x0ec2 | 0x1ec2 | 0xec20 | 0xec21)
        | ("1414", 0x00ba)
        | ("1ae0", 0x0042) => Some(Support::Hypervisor),
        _ => None,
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
    let class = u32::from_str_radix(words.next()?.strip_prefix("class=")?, 16).ok()?;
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
