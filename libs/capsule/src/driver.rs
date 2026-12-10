//! The rules of what a driver declares: the devices it takes, the
//! resources it asks for, the protocols it serves and consumes, its
//! firmware and its DMA, each list in one encoding.

use adkos_proto::capsule::{
    Dma, Driver, FirmwareList, MATCHES_PER_PAGE, Match, MatchPage, NamedResource, ResourceKind,
    Selector,
};

use crate::{Error, ascending, check_pages, distinct};

/// The base address registers of a PCI function.
const PCI_BARS: u8 = 6;
/// The fewest address bits a device may claim.
const MIN_ADDRESS_BITS: u8 = 32;
/// The most address bits a device may claim.
const MAX_ADDRESS_BITS: u8 = 64;
/// The bits of a PCI class mask: interface, subclass and class.
const PCI_CLASS_MASK: u8 = 0b111;

/// Checks the driver record, encoded at `level`: at least one page of
/// matches and none named twice, resources with names of their own and
/// selectors that suit their kind, protocols sorted with none twice, and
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
/// none twice, and each with a name and some bytes.
pub fn check_firmware(list: &FirmwareList<'_>) -> Result<(), Error> {
    let files = list.files.as_slice();
    if files.is_empty()
        || files
            .iter()
            .any(|file| file.name.0.is_empty() || file.size == 0)
    {
        return Err(Error::Firmware);
    }
    let sorted = files
        .windows(2)
        .all(|pair| matches!(pair, [first, second] if first.name.0 < second.name.0));
    sorted.then_some(()).ok_or(Error::Order)
}

fn check_resources(resources: &[NamedResource<'_>]) -> Result<(), Error> {
    if !resources.iter().all(resource_holds) {
        return Err(Error::Resource);
    }
    for (at, resource) in resources.iter().enumerate() {
        let earlier = resources.get(..at).unwrap_or_default();
        if earlier.iter().any(|other| other.name == resource.name) {
            return Err(Error::Order);
        }
    }
    Ok(())
}

/// A name, and a selector that suits the kind: a register window or I/O
/// ports may sit behind a PCI base address register, anything may be named
/// by the firmware's description.
fn resource_holds(resource: &NamedResource<'_>) -> bool {
    if resource.name.0.is_empty() {
        return false;
    }
    match &resource.selector {
        Selector::Bar(bar) => {
            matches!(resource.kind, ResourceKind::Mmio | ResourceKind::Ioport)
                && bar.index < PCI_BARS
        }
        Selector::Firmware(name) => !name.name.0.is_empty(),
        _ => false,
    }
}

fn can_match(each: &Match<'_>) -> bool {
    match each {
        Match::PciId(id) => id.revision_min <= id.revision_max,
        Match::PciClass(class) => class.mask != 0 && class.mask & !PCI_CLASS_MASK == 0,
        Match::UsbId(id) => id.release_min <= id.release_max,
        Match::Acpi(id) => !id.hid.0.is_empty(),
        Match::Devicetree(node) => !node.name.0.is_empty(),
        Match::UsbClass(_) | Match::Virtio(_) => true,
        _ => false,
    }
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
