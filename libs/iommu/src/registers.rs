//! The fields of the VT-d registers that place other registers, decoded
//! over their whole range: any value the specification allows gives an
//! offset inside the span [`register_bytes`] reports, provided both come
//! from the same register reads.
//!
//! Attack:
//! `libs/iommu/src/registers.rs::every_iotlb_offset_lies_in_the_span`,
//! `libs/iommu/src/registers.rs::every_fault_record_lies_in_the_span`,
//! `libs/iommu/src/registers.rs::domain_bits_cover_every_field_value`

use super::PAGE;

/// The bytes of one IOTLB register pair or one fault record.
const RECORD: u64 = 16;

/// ECAP.IRO (bits 17:8): where the IOTLB registers start, in 16-byte units.
const fn iotlb_units(extended: u64) -> u64 {
    extended >> 8 & 0x3ff
}

/// CAP.FRO (bits 33:24): where the fault records start, in 16-byte units.
const fn fault_units(capability: u64) -> u64 {
    capability >> 24 & 0x3ff
}

/// CAP.NFR (bits 47:40): the fault records, less one.
const fn last_fault(capability: u64) -> u64 {
    capability >> 40 & 0xff
}

/// FSTS.FRI (bits 15:8): the fault record the unit wrote first.
pub const fn first_fault(status: u32) -> u64 {
    (status >> 8 & 0xff) as u64
}

/// The offset of the IOTLB invalidate register, the second of the IOTLB
/// pair.
pub const fn iotlb_register(extended: u64) -> u32 {
    iotlb_units(extended)
        .saturating_mul(RECORD)
        .saturating_add(8) as u32
}

/// Whether the high half of a fault record tells of an interrupt request:
/// its reason (FRCD.FR, bits 39:32) is one of interrupt remapping, `20h` to
/// `2Fh`, and its address half holds the entry asked for.
pub const fn is_interrupt_fault(details: u64) -> bool {
    details >> 36 & 0xf == 2
}

/// The offset of fault record `index` (FSTS.FRI), or of the last record
/// when `index` is past it.
pub fn fault_record(capability: u64, index: u64) -> u32 {
    let index = index.min(last_fault(capability));
    fault_units(capability)
        .saturating_add(index)
        .saturating_mul(RECORD) as u32
}

/// The bytes the unit's registers span, in whole pages: at least one page,
/// and enough to hold the IOTLB registers and every fault record.
pub fn register_bytes(capability: u64, extended: u64) -> u64 {
    let iotlb = iotlb_units(extended).saturating_add(1);
    let faults = fault_units(capability)
        .saturating_add(last_fault(capability))
        .saturating_add(1);
    iotlb
        .max(faults)
        .saturating_mul(RECORD)
        .next_multiple_of(PAGE)
}

/// CAP.ND (bits 2:0): the domain ID bits the unit supports, 4, 6, 8, ...,
/// 16; the reserved value 7 counts as 16.
pub fn domain_bits(capability: u64) -> u64 {
    (capability & 7).min(6).saturating_mul(2).saturating_add(4)
}

#[cfg(test)]
mod tests {
    use super::*;

    const IRO: u64 = 0x3ff << 8;
    const FRO: u64 = 0x3ff << 24;
    const NFR: u64 = 0xff << 40;
    const FRI: u32 = 0xff << 8;

    #[test]
    fn every_iotlb_offset_lies_in_the_span() {
        for units in 0..=IRO >> 8 {
            let extended = units << 8 | !IRO;
            assert_eq!(u64::from(iotlb_register(extended)), units * RECORD + 8);
            let span = ((units + 1) * RECORD).next_multiple_of(PAGE);
            assert_eq!(register_bytes(0, extended), span);
        }
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "67 million records outlast the Miri job; safe arithmetic only"
    )]
    fn every_fault_record_lies_in_the_span() {
        for units in 0..=FRO >> 24 {
            for last in 0..=NFR >> 40 {
                let capability = units << 24 | last << 40 | !(FRO | NFR);
                let span = register_bytes(capability, 0);
                assert_eq!(span, ((units + last + 1) * RECORD).next_multiple_of(PAGE));
                for index in 0..=0xff {
                    let record = u64::from(fault_record(capability, index));
                    assert_eq!(record, (units + index.min(last)) * RECORD);
                    assert!(record + RECORD <= span);
                }
            }
        }
    }

    #[test]
    fn the_span_is_at_most_what_the_fields_allow() {
        assert_eq!(register_bytes(u64::MAX, u64::MAX), 0x5000);
        assert_eq!(register_bytes(0, 0), PAGE);
    }

    #[test]
    fn the_first_fault_is_read_from_its_field_alone() {
        for index in 0..=0xff_u32 {
            assert_eq!(first_fault(index << 8 | !FRI), u64::from(index));
        }
    }

    #[test]
    fn domain_bits_cover_every_field_value() {
        let bits: [u64; 8] = core::array::from_fn(|field| domain_bits(field as u64 | !7));
        assert_eq!(bits, [4, 6, 8, 10, 12, 14, 16, 16]);
    }
}
