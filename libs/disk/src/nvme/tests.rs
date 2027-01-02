use super::{
    CONTROLLER_FIELDS, Capabilities, Completion, NAMESPACE_FIELDS, Position, cached, longest,
    namespace_sectors, queue_depth,
};

extern crate std;

const NVM: u64 = 1 << 37;

#[test]
fn every_reported_queue_maximum_fits() {
    let depth = |maximum| queue_depth(maximum, 16);
    assert_eq!(depth(0), None);
    assert_eq!(depth(1), Some(2));
    assert_eq!(depth(7), Some(8));
    assert_eq!(depth(0x000f), Some(16));
    assert_eq!(depth(0x03ff), Some(16));
    assert_eq!(depth(0xffff_0000_0003), Some(4));
    assert_eq!(depth(0xffff), Some(16));
    assert_eq!(queue_depth(0xffff, 1), None);
}

/// Every value of each field of `CAP`, with every bit outside it set and
/// then clear, except those of the NVM command set and the smallest page.
#[test]
fn every_capability_field_is_read_from_its_own_bits() {
    let others = !(0xf << 48);
    let read = |field: u64, at: u32, value: u64| {
        let placed = value << at;
        let full = Capabilities::read(others & !(field << at) | placed, u16::MAX);
        (full, Capabilities::read(NVM | 1 | placed, u16::MAX))
    };
    for value in 0..=0xff {
        let (full, alone) = read(0xff, 24, value);
        let timeout = (value * 500).max(500);
        assert_eq!(full.unwrap().timeout, timeout, "CAP.TO {value}");
        assert_eq!(alone.unwrap().timeout, timeout, "CAP.TO {value}");
    }
    for value in 0..=0xf {
        let (full, alone) = read(0xf, 32, value);
        assert_eq!(full.unwrap().stride, 4 << value, "CAP.DSTRD {value}");
        assert_eq!(alone.unwrap().stride, 4 << value, "CAP.DSTRD {value}");
        let (full, alone) = read(0xf, 48, value);
        assert_eq!(full.is_some(), value == 0, "CAP.MPSMIN {value}");
        assert_eq!(alone.is_some(), value == 0, "CAP.MPSMIN {value}");
    }
    for value in 0..=0xffff {
        let depth = (1..=0xffff)
            .contains(&value)
            .then(|| u16::try_from(value + 1).unwrap_or(u16::MAX));
        assert_eq!(queue_depth(value, u16::MAX), depth, "CAP.MQES {value}");
        let full = queue_depth(!0xffff | value, u16::MAX);
        assert_eq!(full, depth, "CAP.MQES {value}");
    }
}

/// Every `FLBAS` picks the format its bits name, whose bits 6:5 count from
/// 17 formats on.
#[test]
fn every_flbas_names_its_own_format() {
    for flbas in 0..=u8::MAX {
        for formats in [15, 16, 63] {
            let mut identify = namespace(100, formats, flbas, 9);
            let high = if formats > 15 { flbas >> 5 & 3 } else { 0 };
            let chosen = flbas & 0xf | high << 4;
            let expected = (chosen <= formats).then_some(100);
            let what = std::format!("FLBAS {flbas:#x} of {formats}");
            assert_eq!(namespace_sectors(&identify), expected, "{what}");
            identify[128 + 4 * usize::from(chosen) + 2] = 0;
            assert_eq!(namespace_sectors(&identify), None, "{what}");
        }
    }
}

/// Of an LBA format, only 512-byte sectors without metadata are taken, and
/// the performance and reserved bits above them do not count.
#[test]
fn every_bit_of_an_lba_format_belongs_to_its_field() {
    let sectors = |format: u32| {
        let mut identify = namespace(100, 0, 0, 0);
        identify[128..132].copy_from_slice(&format.to_le_bytes());
        namespace_sectors(&identify)
    };
    for shift in 0..=0xff {
        let expected = (shift == 9).then_some(100);
        assert_eq!(sectors(shift << 16), expected, "LBADS {shift}");
        assert_eq!(sectors(shift << 16 | 0xff << 24), expected, "LBADS {shift}");
    }
    for bit in 0..16 {
        assert_eq!(sectors(9 << 16 | 1 << bit), None, "MS bit {bit}");
    }
}

#[test]
fn capabilities_need_the_nvm_set_and_4_kib_pages() {
    let read = |capabilities| Capabilities::read(capabilities, 16);
    assert_eq!(read(0xffff), None);
    assert_eq!(read(NVM | 0xffff | 1 << 48), None);
    let fastest = read(NVM | 0xffff).unwrap();
    assert_eq!(
        (fastest.depth, fastest.timeout, fastest.stride),
        (16, 500, 4)
    );
    let slowest = read(NVM | 0xffff | 0xff << 24 | 0xf << 32).unwrap();
    assert_eq!((slowest.timeout, slowest.stride), (127_500, 4 << 15));
}

#[test]
fn a_completion_counts_only_in_its_phase_and_for_its_command() {
    let word = |command: u32, phase: u32, status: u32| command | phase << 16 | status << 17;
    assert_eq!(Completion::read(word(7, 1, 0), true, 7), Completion::Done);
    assert_eq!(
        Completion::read(word(7, 0, 0), true, 7),
        Completion::Pending
    );
    assert_eq!(Completion::read(word(7, 0, 0), false, 7), Completion::Done);
    assert_eq!(Completion::read(word(6, 1, 0), true, 7), Completion::Failed);
    assert_eq!(Completion::read(word(7, 1, 2), true, 7), Completion::Failed);
}

#[test]
fn a_queue_wraps_and_flips_its_phase() {
    let mut position = Position::new();
    for index in 1..4 {
        position.advance(4);
        assert_eq!(position, Position { index, phase: true });
    }
    position.advance(4);
    assert_eq!(
        position,
        Position {
            index: 0,
            phase: false
        }
    );
}

#[expect(clippy::arithmetic_side_effects, reason = "format indices below 64")]
fn namespace(sectors: u64, formats: u8, flbas: u8, chosen_shift: u8) -> [u8; 4096] {
    let mut identify = [0; 4096];
    identify[..8].copy_from_slice(&sectors.to_le_bytes());
    identify[25] = formats;
    identify[26] = flbas;
    let chosen = usize::from(
        flbas & 0xf
            | if formats >= 16 {
                (flbas >> 5 & 3) << 4
            } else {
                0
            },
    );
    identify[128 + 4 * chosen + 2] = chosen_shift;
    identify
}

#[test]
fn a_namespace_needs_512_byte_sectors_in_a_listed_format() {
    assert_eq!(namespace_sectors(&namespace(100, 0, 0, 9)), Some(100));
    assert_eq!(namespace_sectors(&namespace(100, 0, 0, 12)), None);
    assert_eq!(namespace_sectors(&namespace(0, 0, 0, 9)), None);
    assert_eq!(namespace_sectors(&namespace(100, 0, 1, 9)), None);
    assert_eq!(namespace_sectors(&namespace(100, 3, 3, 9)), Some(100));
    assert_eq!(
        namespace_sectors(&namespace(u64::MAX, 0, 0, 9)),
        Some(u64::MAX)
    );
    assert_eq!(namespace_sectors(&[0; 100]), None);
}

#[test]
fn past_16_formats_the_high_bits_of_flbas_count() {
    let flbas = 0b0110_0001;
    assert_eq!(namespace_sectors(&namespace(100, 63, flbas, 9)), Some(100));
    assert_eq!(namespace_sectors(&namespace(100, 48, flbas, 9)), None);
    let reserved = namespace(100, 15, flbas, 9);
    assert_eq!(namespace_sectors(&reserved), Some(100));
}

#[test]
fn a_format_with_metadata_is_refused() {
    let mut interleaved = namespace(100, 0, 1 << 4, 9);
    interleaved[128] = 8;
    assert_eq!(namespace_sectors(&interleaved), None);
    let mut apart = namespace(100, 0, 0, 9);
    apart[129] = 1;
    assert_eq!(namespace_sectors(&apart), None);
}

#[test]
fn more_than_64_formats_is_refused() {
    assert_eq!(namespace_sectors(&namespace(100, 63, 0, 9)), Some(100));
    assert_eq!(namespace_sectors(&namespace(100, 64, 0, 9)), None);
    assert_eq!(namespace_sectors(&namespace(100, 200, 0, 9)), None);
}

#[test]
fn the_fields_read_end_with_the_last_of_64_lba_formats() {
    assert_eq!(NAMESPACE_FIELDS, 128 + 4 * 64);
}

#[test]
fn bit_0_of_byte_525_alone_tells_of_a_write_cache() {
    let mut identify = [0xff; CONTROLLER_FIELDS];
    for byte in 0..=u8::MAX {
        identify[525] = byte;
        assert_eq!(cached(&identify), byte % 2 == 1);
    }
}

#[test]
fn byte_77_alone_tells_the_most_a_command_moves() {
    let mut identify = [0xff; CONTROLLER_FIELDS];
    for byte in 0..=u8::MAX {
        identify[77] = byte;
        let most = match byte {
            1 => 8 << 10,
            2 => 16 << 10,
            _ => 32 << 10,
        };
        assert_eq!(longest(&identify, 32 << 10), most, "{byte}");
        assert_eq!(longest(&identify, 4096), 4096);
    }
}
