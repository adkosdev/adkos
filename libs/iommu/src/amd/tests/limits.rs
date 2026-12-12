//! Mappings pushed to the highest device address a domain maps, `LIMIT`:
//! ranges that end exactly at it, pass it by a page, ten times over it or
//! wrap past `u64::MAX`. Each refused range allocates no table, sends no
//! command and leaves the domain mapping as before.

use super::*;

const SOURCE: u16 = 0x0018;
/// Where every mapping here points; only the device address matters.
const PHYSICAL: u64 = 0x5000;

/// A unit with `SOURCE` attached and the commands of attaching dropped.
fn attached() -> (Fake, AmdIommu) {
    let mut fake = Fake::new();
    let mut iommu = AmdIommu::new(&mut fake).unwrap();
    iommu.enable(&mut fake).unwrap();
    iommu.attach(&mut fake, SOURCE).unwrap();
    fake.commands.clear();
    (fake, iommu)
}

/// Asserts that mapping `pages` pages at `address` onto `physical` is
/// refused and changes nothing.
fn refused(fake: &mut Fake, iommu: &mut AmdIommu, address: u64, physical: u64, pages: u64) {
    let tables = fake.tables.len();
    let result = iommu.map(fake, SOURCE, address, physical, pages);
    assert_eq!(result, Err(Error::Unsupported), "{address:#x} {pages}");
    assert_eq!(fake.tables.len(), tables);
    assert!(fake.commands.is_empty());
}

#[test]
fn a_mapping_may_end_at_the_limit_but_not_pass_it() {
    let (mut fake, mut iommu) = attached();
    let last = LIMIT.saturating_sub(PAGE);
    refused(&mut fake, &mut iommu, last, PHYSICAL, 2);
    refused(&mut fake, &mut iommu, last.saturating_add(1), PHYSICAL, 1);
    refused(&mut fake, &mut iommu, LIMIT, PHYSICAL, 1);
    iommu.map(&mut fake, SOURCE, last, PHYSICAL, 1).unwrap();
    assert_eq!(fake.translate(SOURCE, last), Some(PHYSICAL));
    assert_eq!(fake.translate(SOURCE, 0), None);
}

#[test]
fn mappings_ten_times_past_the_limit_or_wrapping_are_refused() {
    let (mut fake, mut iommu) = attached();
    let ten_times = LIMIT.saturating_mul(10);
    refused(&mut fake, &mut iommu, ten_times, PHYSICAL, 1);
    refused(&mut fake, &mut iommu, 0, PHYSICAL, ten_times / PAGE);
    refused(&mut fake, &mut iommu, u64::MAX, PHYSICAL, 1);
    refused(&mut fake, &mut iommu, !(PAGE - 1), PHYSICAL, 1);
    refused(&mut fake, &mut iommu, 0, PHYSICAL, u64::MAX);
    refused(&mut fake, &mut iommu, 0, PHYSICAL, u64::MAX / PAGE);
    refused(&mut fake, &mut iommu, 0, u64::MAX, 1);
    refused(
        &mut fake,
        &mut iommu,
        LIMIT.saturating_sub(PAGE),
        PHYSICAL,
        u64::MAX,
    );
    let second = 0x10_0000 + PAGE;
    iommu
        .map(&mut fake, SOURCE, 0x10_0000, PHYSICAL, 2)
        .unwrap();
    assert_eq!(fake.translate(SOURCE, second), Some(PHYSICAL + PAGE));
}
