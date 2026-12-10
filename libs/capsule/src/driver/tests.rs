use adkos_proto::capsule::{
    AcpiId, Bar, Compatible, Firmware, FirmwareName, PciClass, PciId, ProtocolRef, UsbClass, UsbId,
    UsbLevel, Virtio,
};
use adkos_wire::{List, Ref, Text};

use super::*;

fn dma() -> Dma {
    Dma::default()
        .with_address_bits(64)
        .with_alignment(4096)
        .with_max_segment(65_536)
}

fn resource(
    name: &'static str,
    kind: ResourceKind,
    selector: Selector<'static>,
) -> NamedResource<'static> {
    NamedResource::default()
        .with_name(Text(name))
        .with_kind(kind)
        .with_selector(selector)
}

fn driver() -> Driver<'static> {
    let mut matches = List::default();
    matches.push(Ref::new([1; 64])).unwrap();
    let mut resources = List::default();
    let registers = resource(
        "registers",
        ResourceKind::Mmio,
        Selector::Bar(Bar::default()),
    );
    resources.push(registers).unwrap();
    Driver::default()
        .with_matches(matches)
        .with_resources(resources)
        .with_dma(dma())
}

fn virtio(device: u16) -> Match<'static> {
    Match::Virtio(Virtio::default().with_device(device))
}

fn page(first: u16, count: u16) -> MatchPage<'static> {
    let mut matches = List::default();
    for device in first..first.saturating_add(count) {
        matches.push(virtio(device)).unwrap();
    }
    MatchPage::default().with_matches(matches)
}

fn one(each: Match<'static>) -> [MatchPage<'static>; 1] {
    [MatchPage::default().with_matches(List::from_slice(&[each]).unwrap())]
}

#[test]
fn a_plain_driver_holds() {
    assert_eq!(check(&driver(), 0), Ok(()));
}

#[test]
fn a_driver_takes_some_device_and_names_each_page_once() {
    assert_eq!(
        check(&driver().with_matches(List::default()), 0),
        Err(Error::Pages)
    );
    let twice = List::from_slice(&[Ref::new([1; 64]), Ref::new([1; 64])]).unwrap();
    assert_eq!(check(&driver().with_matches(twice), 0), Err(Error::Order));
}

#[test]
fn matches_have_one_encoding_and_can_be_met() {
    assert_eq!(check_matches(&[page(1, 32), page(33, 1)], 0), Ok(()));
    assert_eq!(
        check_matches(&[page(1, 4), page(5, 1)], 0),
        Err(Error::Pages)
    );
    assert_eq!(
        check_matches(&[page(5, 32), page(1, 1)], 0),
        Err(Error::Order)
    );
    let backwards = List::from_slice(&[virtio(2), virtio(1)]).unwrap();
    let backwards = [MatchPage::default().with_matches(backwards)];
    assert_eq!(check_matches(&backwards, 0), Err(Error::Order));
    let pci = PciId::default().with_vendor(0x1af4).with_revision_max(0xff);
    assert_eq!(check_matches(&one(Match::PciId(pci)), 0), Ok(()));
    let unmet = [
        Match::PciId(pci.with_revision_min(2).with_revision_max(1)),
        Match::PciClass(PciClass::default()),
        Match::PciClass(PciClass::default().with_mask(0b1000)),
        Match::UsbId(UsbId::default().with_release_min(2)),
        Match::Acpi(AcpiId::default()),
    ];
    for each in unmet {
        assert_eq!(check_matches(&one(each), 0), Err(Error::Match), "{each:?}");
    }
}

#[test]
fn devices_that_cannot_exist_are_not_matched() {
    let pci = PciId::default().with_vendor(0xffff).with_revision_max(0xff);
    assert_eq!(check_matches(&one(Match::PciId(pci)), 0), Err(Error::Match));
    assert_eq!(check_matches(&one(virtio(0)), 0), Err(Error::Match));
}

#[test]
fn a_class_match_leaves_out_only_bytes_that_are_zero() {
    let pci = PciClass::default().with_class(1).with_mask(0b100);
    assert_eq!(check_matches(&one(Match::PciClass(pci)), 0), Ok(()));
    let pci = Match::PciClass(pci.with_subclass(6));
    assert_eq!(check_matches(&one(pci), 0), Err(Error::Match));
    let usb = UsbClass::default()
        .with_class(9)
        .with_level(UsbLevel::Device)
        .with_mask(0b100);
    assert_eq!(check_matches(&one(Match::UsbClass(usb)), 0), Ok(()));
    for broken in [
        usb.with_mask(0),
        usb.with_mask(0b1100),
        usb.with_protocol(2),
    ] {
        let each = Match::UsbClass(broken);
        assert_eq!(check_matches(&one(each), 0), Err(Error::Match), "{each:?}");
    }
}

#[test]
fn firmware_identifiers_have_their_standard_spelling() {
    let acpi = |hid: &'static str| Match::Acpi(AcpiId::default().with_hid(Text(hid)));
    let tree = |name: &'static str| Match::Devicetree(Compatible::default().with_name(Text(name)));
    for each in [acpi("PNP0A08"), acpi("MSFT0101"), tree("virtio,mmio")] {
        assert_eq!(check_matches(&one(each), 0), Ok(()), "{each:?}");
    }
    for each in [
        acpi("pnp0a08"),
        acpi("PNP0a08"),
        acpi("PN10A08"),
        acpi("PNP0A0"),
        acpi("PNP0A0G"),
        acpi("ACPI00000"),
        acpi("\u{e9}CPI0000"),
        tree("virtio, mmio"),
        tree(""),
    ] {
        assert_eq!(check_matches(&one(each), 0), Err(Error::Match), "{each:?}");
    }
}

#[test]
fn resources_have_names_of_their_own_and_fitting_selectors() {
    let with = |extra: NamedResource<'static>| {
        let mut resources = driver().resources;
        resources.push(extra).unwrap();
        driver().with_resources(resources)
    };
    let named = Selector::Firmware(FirmwareName::default().with_name(Text("irq0")));
    assert_eq!(
        check(&with(resource("wake", ResourceKind::Interrupt, named)), 0),
        Ok(())
    );
    let broken = [
        (
            resource("registers", ResourceKind::Interrupt, named),
            Error::Order,
        ),
        (
            resource("irq", ResourceKind::Interrupt, named),
            Error::Order,
        ),
        (
            resource("wake up", ResourceKind::Interrupt, named),
            Error::Resource,
        ),
        (
            resource("", ResourceKind::Interrupt, named),
            Error::Resource,
        ),
        (
            resource(
                "irq",
                ResourceKind::Interrupt,
                Selector::Bar(Bar::default()),
            ),
            Error::Resource,
        ),
        (
            resource(
                "high",
                ResourceKind::Mmio,
                Selector::Bar(Bar::default().with_index(6)),
            ),
            Error::Resource,
        ),
        (
            resource(
                "x",
                ResourceKind::Clock,
                Selector::Firmware(FirmwareName::default()),
            ),
            Error::Resource,
        ),
    ];
    for (extra, error) in broken {
        assert_eq!(check(&with(extra), 0), Err(error), "{extra:?}");
    }
}

#[test]
fn protocols_are_sorted_and_unique() {
    let (one, two) = (ProtocolRef::System(1), ProtocolRef::System(2));
    let list = |items: &[ProtocolRef<'static>]| List::from_slice(items).unwrap();
    assert_eq!(check(&driver().with_serves(list(&[one, two])), 0), Ok(()));
    assert_eq!(
        check(&driver().with_serves(list(&[two, one])), 0),
        Err(Error::Order)
    );
    assert_eq!(
        check(&driver().with_consumes(list(&[one, one])), 0),
        Err(Error::Order)
    );
}

#[test]
fn dma_limits_agree() {
    assert_eq!(
        check(&driver().with_dma(dma().with_boundary(65_536)), 0),
        Ok(())
    );
    for broken in [
        dma().with_address_bits(31),
        dma().with_address_bits(65),
        dma().with_alignment(0),
        dma().with_alignment(3000),
        dma().with_boundary(3000),
        dma().with_boundary(4096),
        dma().with_max_segment(1024),
    ] {
        assert_eq!(
            check(&driver().with_dma(broken), 0),
            Err(Error::Dma),
            "{broken:?}"
        );
    }
}

#[test]
fn firmware_files_are_named_sorted_and_not_empty() {
    let file =
        |name: &'static str, size: u64| Firmware::default().with_name(Text(name)).with_size(size);
    let list = |files: &[Firmware<'static>]| {
        FirmwareList::default().with_files(List::from_slice(files).unwrap())
    };
    assert_eq!(
        check_firmware(&list(&[file("a.bin", 1), file("b.bin", 9)])),
        Ok(())
    );
    assert_eq!(check_firmware(&list(&[])), Err(Error::Firmware));
    assert_eq!(check_firmware(&list(&[file("", 1)])), Err(Error::Firmware));
    assert_eq!(
        check_firmware(&list(&[file("a\nb", 1)])),
        Err(Error::Firmware)
    );
    assert_eq!(
        check_firmware(&list(&[file("a.bin", 0)])),
        Err(Error::Firmware)
    );
    let backwards = [file("b.bin", 1), file("a.bin", 1)];
    assert_eq!(check_firmware(&list(&backwards)), Err(Error::Order));
    let twice = [file("a.bin", 1), file("a.bin", 2)];
    assert_eq!(check_firmware(&list(&twice)), Err(Error::Order));
}
