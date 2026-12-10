//! The rules of what a driver declares: the devices it takes, the
//! resources it asks for, the protocols it serves and consumes, its
//! firmware and its DMA, each list in one encoding.

use adkos_proto::capsule::{
    AcpiId, Dma, Driver, FirmwareList, MATCHES_PER_PAGE, Match, MatchPage, NamedResource,
    ResourceKind, Selector,
};

use crate::{Error, ascending, check_pages, distinct};

/// The base address registers of a PCI function.
const PCI_BARS: u8 = 6;
/// The fewest address bits a device may claim.
const MIN_ADDRESS_BITS: u8 = 32;
/// The most address bits a device may claim.
const MAX_ADDRESS_BITS: u8 = 64;
/// The bits of a class mask: the last byte, the middle one and the class.
const CLASS_MASK: u8 = 0b111;
/// The PCI vendor ID that an absent function reads as.
const NO_PCI_VENDOR: u16 = 0xffff;
/// The hexadecimal digits that end an ACPI hardware identifier.
const ACPI_ID_DIGITS: usize = 4;

/// Checks the driver record, encoded at `level`: at least one page of
/// matches and none named twice, resources sorted by name with none twice
/// and selectors that suit their kind, protocols sorted with none twice, and
/// DMA limits that agree (a segment no longer than the boundary).
pub fn check(driver: &Driver<'_>, level: u32) -> Result<(), Error> {
    let pages = driver.matches.as_slice();
    if pages.is_empty() {
        return Err(Error::Pages);
    }
    distinct(pages)?;
    check_resources(driver.resources.as_slice())?;
    ascending(driver.serves.as_slice(), level)?;
    ascending(driver.consumes.as_slice(), level)?;
    dma_holds(&driver.dma).then_some(()).ok_or(Error::Dma)
}

/// Checks the pages the driver names, in its order, encoded at `level`:
/// every page but the last full, none empty, and the matches across them
/// in ascending order of their encoded bytes with no two alike.
pub fn check_matches(pages: &[MatchPage<'_>], level: u32) -> Result<(), Error> {
    let matches = pages.iter().map(|page| page.matches.as_slice());
    check_pages(matches, MATCHES_PER_PAGE, level, |each| {
        can_match(each).then_some(()).ok_or(Error::Match)
    })
}

/// Checks the firmware list: at least one file, files sorted by name with
/// none twice, and each with a name of visible ASCII and some bytes.
pub fn check_firmware(list: &FirmwareList<'_>) -> Result<(), Error> {
    let files = list.files.as_slice();
    if files.is_empty()
        || !files
            .iter()
            .all(|file| is_name(file.name.0) && file.size > 0)
    {
        return Err(Error::Firmware);
    }
    sorted_by_name(files.iter().map(|file| file.name.0))
}

fn check_resources(resources: &[NamedResource<'_>]) -> Result<(), Error> {
    if !resources.iter().all(resource_holds) {
        return Err(Error::Resource);
    }
    sorted_by_name(resources.iter().map(|resource| resource.name.0))
}

/// Names in ascending order of their bytes, none twice.
fn sorted_by_name<'n>(mut names: impl Iterator<Item = &'n str>) -> Result<(), Error> {
    let Some(mut previous) = names.next() else {
        return Ok(());
    };
    for name in names {
        if previous >= name {
            return Err(Error::Order);
        }
        previous = name;
    }
    Ok(())
}

/// Not empty, and only visible ASCII: no space, control or other character
/// that could make two names look alike.
fn is_name(name: &str) -> bool {
    !name.is_empty() && name.bytes().all(|byte| byte.is_ascii_graphic())
}

/// A name, and a selector that suits the kind: a register window or I/O
/// ports may sit behind a PCI base address register, anything may be named
/// by the firmware's description.
fn resource_holds(resource: &NamedResource<'_>) -> bool {
    if !is_name(resource.name.0) {
        return false;
    }
    match &resource.selector {
        Selector::Bar(bar) => {
            matches!(resource.kind, ResourceKind::Mmio | ResourceKind::Ioport)
                && bar.index < PCI_BARS
        }
        Selector::Firmware(name) => is_name(name.name.0),
        _ => false,
    }
}

fn can_match(each: &Match<'_>) -> bool {
    match each {
        Match::PciId(id) => id.vendor != NO_PCI_VENDOR && id.revision_min <= id.revision_max,
        Match::PciClass(class) => {
            class_holds([class.class, class.subclass, class.interface], class.mask)
        }
        Match::UsbId(id) => id.release_min <= id.release_max,
        Match::UsbClass(class) => {
            class_holds([class.class, class.subclass, class.protocol], class.mask)
        }
        Match::Acpi(id) => is_acpi_id(id),
        Match::Devicetree(node) => is_name(node.name.0),
        Match::Virtio(virtio) => virtio.device != 0,
        _ => false,
    }
}

/// A mask of at least one of the three bytes, and every byte it leaves out
/// 0, so one set of devices has one encoding. `bytes` runs from the class to
/// the last byte, and the mask's bit 2 is the class.
fn class_holds(bytes: [u8; 3], mask: u8) -> bool {
    let left_out_are_zero = bytes
        .iter()
        .zip([0b100, 0b010, 0b001])
        .all(|(byte, bit)| mask & bit != 0 || *byte == 0);
    mask != 0 && mask & !CLASS_MASK == 0 && left_out_are_zero
}

/// A PNP ID (`PNP0A08`: three uppercase letters) or an ACPI ID (`MSFT0101`:
/// four uppercase letters or digits), then four uppercase hexadecimal
/// digits.
fn is_acpi_id(id: &AcpiId<'_>) -> bool {
    let hid = id.hid.0;
    let Some((vendor, digits)) = hid.split_at_checked(hid.len().saturating_sub(ACPI_ID_DIGITS))
    else {
        return false;
    };
    let vendor_holds = match vendor.len() {
        3 => vendor.bytes().all(|byte| byte.is_ascii_uppercase()),
        4 => vendor
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit()),
        _ => false,
    };
    let is_hex_digit = |byte: u8| byte.is_ascii_digit() || (b'A'..=b'F').contains(&byte);
    vendor_holds && digits.len() == ACPI_ID_DIGITS && digits.bytes().all(is_hex_digit)
}

fn dma_holds(dma: &Dma) -> bool {
    (MIN_ADDRESS_BITS..=MAX_ADDRESS_BITS).contains(&dma.address_bits)
        && dma.alignment.is_power_of_two()
        && (dma.boundary == 0 || dma.boundary.is_power_of_two())
        && dma.max_segment >= dma.alignment
        && (dma.boundary == 0 || u64::from(dma.max_segment) <= dma.boundary)
}

#[cfg(test)]
mod tests;
