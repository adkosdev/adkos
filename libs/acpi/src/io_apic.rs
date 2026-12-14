//! The registers of an I/O APIC the MADT lists, reached through its 8-bit
//! select register (Intel 82093AA datasheet, "Register Description"): the
//! version register says how many redirection entries the unit has, and
//! each entry is the register pair from 0x10 + 2n. The fields are decoded
//! over their whole range, so whatever count a unit reports, no entry it
//! names falls past the select register's reach onto another register.
//!
//! Attack:
//! `libs/acpi/src/io_apic.rs::no_reported_count_reaches_past_the_select_register`

use crate::IoApic;

/// The I/O APIC version register: bits 23:16 hold the last redirection entry.
pub const VERSION_REGISTER: u32 = 1;
const FIRST_REDIRECTION: u32 = 0x10;
/// The entries whose two registers the 8-bit select register can name.
const REACHABLE_ENTRIES: u32 = (0x100 - FIRST_REDIRECTION) / 2;

impl IoApic {
    /// The register holding the low half of the redirection entry of
    /// interrupt `gsi`, given the unit's version register, or `None` when
    /// the unit does not serve `gsi`. The high half is the next register.
    #[must_use]
    pub const fn redirection(&self, version: u32, gsi: u32) -> Option<u32> {
        let Some(index) = gsi.checked_sub(self.base) else {
            return None;
        };
        if index < entries(version) {
            Some(FIRST_REDIRECTION.saturating_add(index.saturating_mul(2)))
        } else {
            None
        }
    }
}

/// The redirection entries the unit reports, at most the ones in reach.
const fn entries(version: u32) -> u32 {
    let reported = (version >> 16 & 0xff).saturating_add(1);
    if reported < REACHABLE_ENTRIES {
        reported
    } else {
        REACHABLE_ENTRIES
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const UNIT: IoApic = IoApic {
        id: 2,
        address: 0xfec0_0000,
        base: 24,
    };

    #[test]
    fn a_unit_of_24_entries_serves_its_24_interrupts() {
        let version = 23 << 16 | 0x20;
        assert_eq!(UNIT.redirection(version, 23), None);
        assert_eq!(UNIT.redirection(version, 24), Some(0x10));
        assert_eq!(UNIT.redirection(version, 47), Some(0x3e));
        assert_eq!(UNIT.redirection(version, 48), None);
    }

    /// The interrupts past the unit's base that the test below asks for:
    /// more than any count the version register can report. Miri gets fewer,
    /// as it runs them some thousand times slower.
    const OFFSETS: u32 = if cfg!(miri) { 0x1ff } else { 0xffff };

    #[test]
    fn no_reported_count_reaches_past_the_select_register() {
        for last in 0..=0xff_u32 {
            let version = last << 16 | 0xff00_ffff;
            let served = (0..=OFFSETS)
                .filter_map(|offset| UNIT.redirection(version, UNIT.base.saturating_add(offset)));
            let mut count = 0;
            for register in served {
                assert!((FIRST_REDIRECTION..0xff).contains(&register), "{last}");
                count += 1;
            }
            assert_eq!(count, (last + 1).min(REACHABLE_ENTRIES), "{last}");
        }
    }

    #[test]
    fn only_interrupts_from_the_unit_base_are_served() {
        assert_eq!(UNIT.redirection(u32::MAX, 0), None);
        let top = IoApic {
            base: u32::MAX,
            ..UNIT
        };
        assert_eq!(top.redirection(u32::MAX, u32::MAX), Some(0x10));
    }
}
