//! The fields of the xHCI capability registers (xHCI specification,
//! section 5.3), decoded over their whole range: the tests run every value
//! each narrow field allows with the other bits set, so a mask or shift that
//! takes in a neighbour fails.
//!
//! Attack: `libs/hid/src/xhci/capabilities.rs::every_scratchpad_count_is_read`,
//! `libs/hid/src/xhci/capabilities.rs::offsets_keep_each_address_bit`

/// CAPLENGTH (bits 7:0 of the first register): where the operational
/// registers start.
#[must_use]
pub const fn operational_offset(first: u32) -> usize {
    (first & 0xff) as usize
}

/// HCIVERSION (bits 31:16 of the first register), in binary-coded decimal.
#[must_use]
pub const fn interface_version(first: u32) -> u32 {
    first >> 16
}

/// HCSPARAMS1.MaxSlots (bits 7:0): the device slots the controller has.
#[must_use]
pub const fn device_slots(structure: u32) -> u32 {
    structure & 0xff
}

/// HCSPARAMS1.MaxPorts (bits 31:24): the root hub's ports.
#[must_use]
pub const fn root_ports(structure: u32) -> usize {
    (structure >> 24) as usize
}

/// The scratchpad pages the controller asks for, from HCSPARAMS2: Max
/// Scratchpad Buffers Hi (bits 25:21) above Lo (bits 31:27).
#[must_use]
pub const fn scratchpad_pages(parameters: u32) -> usize {
    ((parameters >> 21 & 0x1f) << 5 | parameters >> 27) as usize
}

/// HCCPARAMS1.xECP (bits 31:16): where the extended capabilities start, in
/// bytes from the start of the registers; 0 for none.
#[must_use]
pub const fn extended_capabilities_offset(features: u32) -> usize {
    ((features >> 16) as usize).saturating_mul(4)
}

/// How far the next extended capability is from one, in bytes: bits 15:8 of
/// its first register, in dwords; 0 for none.
#[must_use]
pub const fn next_extended_offset(capability: u32) -> usize {
    ((capability >> 8 & 0xff) as usize).saturating_mul(4)
}

/// HCCPARAMS1.CSZ (bit 2): the bytes of each context, 32 or 64.
#[must_use]
pub const fn context_size(features: u32) -> usize {
    if features & 1 << 2 == 0 { 32 } else { 64 }
}

/// HCCPARAMS1.AC64 (bit 0): how many bits of address the controller takes.
#[must_use]
pub const fn address_bits(features: u32) -> u64 {
    if features & 1 == 0 { 32 } else { 64 }
}

/// RTSOFF: where the runtime registers start, its low 5 bits reserved.
#[must_use]
pub const fn runtime_offset(register: u32) -> usize {
    (register & !0x1f) as usize
}

/// DBOFF: where the doorbells start, its low 2 bits reserved.
#[must_use]
pub const fn doorbell_offset(register: u32) -> usize {
    (register & !0x3) as usize
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn byte_fields_are_read_alone() {
        for value in 0..=0xff_u32 {
            let others = !0xff;
            assert_eq!(operational_offset(value | others), value as usize);
            assert_eq!(device_slots(value | others), value);
            assert_eq!(root_ports(value << 24 | !(0xff << 24)), value as usize);
            let next = next_extended_offset(value << 8 | !(0xff << 8));
            assert_eq!(next, value as usize * 4);
        }
    }

    #[test]
    fn word_fields_are_read_alone() {
        for value in 0..=0xffff_u32 {
            let low = !(0xffff << 16);
            assert_eq!(interface_version(value << 16 | low), value);
            assert_eq!(
                extended_capabilities_offset(value << 16 | low),
                value as usize * 4
            );
            assert_eq!(
                extended_capabilities_offset(value << 16),
                value as usize * 4
            );
        }
        assert_eq!(extended_capabilities_offset(u32::MAX), 0x3_fffc);
    }

    #[test]
    fn every_scratchpad_count_is_read() {
        for hi in 0..=0x1f_u32 {
            for lo in 0..=0x1f_u32 {
                let others = !(0x1f << 21 | 0x1f << 27);
                let pages = scratchpad_pages(hi << 21 | lo << 27 | others);
                assert_eq!(pages, (hi << 5 | lo) as usize);
            }
        }
        assert_eq!(scratchpad_pages(u32::MAX), 1023);
    }

    #[test]
    fn address_bits_is_bit_0_alone() {
        assert_eq!(address_bits(!1), 32);
        assert_eq!(address_bits(1), 64);
    }

    #[test]
    fn context_size_is_bit_2_alone() {
        assert_eq!(context_size(!(1 << 2)), 32);
        assert_eq!(context_size(1 << 2), 64);
        assert_eq!(context_size(0), 32);
        assert_eq!(context_size(u32::MAX), 64);
    }

    #[test]
    fn offsets_drop_their_reserved_bits_only() {
        for low in 0..32_u32 {
            let high = 0xffff_ffe0;
            assert_eq!(runtime_offset(high | low), high as usize);
            assert_eq!(doorbell_offset(high | low), (high | low & !3) as usize);
        }
    }

    #[test]
    fn offsets_keep_each_address_bit() {
        for bit in 0..32 {
            let value = 1_u32 << bit;
            let kept = |reserved: u32| if bit < reserved { 0 } else { value as usize };
            assert_eq!(runtime_offset(value), kept(5));
            assert_eq!(doorbell_offset(value), kept(2));
        }
    }
}
