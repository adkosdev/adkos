use super::{Capabilities, Completion, NAMESPACE_FIELDS, Position, namespace_sectors, queue_depth};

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
