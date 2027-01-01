extern crate std;

use std::vec::Vec;

use super::*;

const CODE: u32 = 1 | 4;
const DATA: u32 = 2 | 4;
const PAYLOAD_OFFSET: usize = 0x100;

struct Fixture {
    kind: u32,
    flags: u32,
    offset: u64,
    address: u64,
    file_size: u64,
    memory_size: u64,
}

fn load(flags: u32, offset: u64, address: u64, file_size: u64, memory_size: u64) -> Fixture {
    Fixture {
        kind: SEGMENT_LOAD,
        flags,
        offset,
        address,
        file_size,
        memory_size,
    }
}

fn image(entry: u64, headers: &[Fixture], payload: usize) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&MAGIC);
    bytes.extend_from_slice(&[CLASS_64, LITTLE_ENDIAN, CURRENT_VERSION]);
    bytes.resize(16, 0);
    bytes.extend_from_slice(&TYPE_EXECUTABLE.to_le_bytes());
    bytes.extend_from_slice(&(Machine::X86_64 as u16).to_le_bytes());
    bytes.extend_from_slice(&1u32.to_le_bytes());
    bytes.extend_from_slice(&entry.to_le_bytes());
    bytes.extend_from_slice(&(HEADER_SIZE as u64).to_le_bytes());
    bytes.extend_from_slice(&0u64.to_le_bytes());
    bytes.extend_from_slice(&0u32.to_le_bytes());
    bytes.extend_from_slice(&u16::try_from(HEADER_SIZE).unwrap().to_le_bytes());
    bytes.extend_from_slice(&u16::try_from(PROGRAM_HEADER_SIZE).unwrap().to_le_bytes());
    bytes.extend_from_slice(&u16::try_from(headers.len()).unwrap().to_le_bytes());
    bytes.resize(HEADER_SIZE, 0);
    for header in headers {
        bytes.extend_from_slice(&header.kind.to_le_bytes());
        bytes.extend_from_slice(&header.flags.to_le_bytes());
        bytes.extend_from_slice(&header.offset.to_le_bytes());
        bytes.extend_from_slice(&header.address.to_le_bytes());
        bytes.extend_from_slice(&header.address.to_le_bytes());
        bytes.extend_from_slice(&header.file_size.to_le_bytes());
        bytes.extend_from_slice(&header.memory_size.to_le_bytes());
        bytes.extend_from_slice(&0x1000u64.to_le_bytes());
    }
    assert!(
        bytes.len() <= PAYLOAD_OFFSET,
        "fixtures support a few program headers only"
    );
    bytes.resize(PAYLOAD_OFFSET, 0);
    bytes.extend((0..payload).map(|index| u8::try_from(index % 251).unwrap()));
    bytes
}

fn kernel_like() -> Vec<u8> {
    image(
        0x20_0010,
        &[
            load(CODE, 0x100, 0x20_0000, 0x40, 0x40),
            load(DATA, 0x140, 0x20_1000, 0x20, 0x2000),
        ],
        0x200,
    )
}

#[test]
fn parses_entry_and_loadable_segments() {
    let bytes = kernel_like();
    let executable = Executable::parse(&bytes, Machine::X86_64).unwrap();
    assert_eq!(executable.entry(), 0x20_0010);
    let segments: Vec<_> = executable.segments().collect();
    assert_eq!(segments.len(), 2);
    assert_eq!(segments[0].address, 0x20_0000);
    assert_eq!(segments[0].data, &bytes[0x100..0x140]);
    assert!(segments[0].executable);
    assert_eq!(segments[1].data.len(), 0x20);
    assert_eq!(segments[1].memory_size, 0x2000);
    assert!(!segments[1].executable);
    assert!(segments[1].writable && !segments[0].writable);
}

#[test]
fn span_covers_all_segments_including_zero_fill() {
    let bytes = kernel_like();
    let executable = Executable::parse(&bytes, Machine::X86_64).unwrap();
    assert_eq!(executable.span(), (0x20_0000, 0x20_3000));
}

#[test]
fn skips_segments_that_are_not_loadable() {
    let mut note = load(0, 0x100, 0, 0x10, 0x10);
    note.kind = 4;
    let bytes = image(
        0x1000,
        &[note, load(CODE, 0x100, 0x1000, 0x10, 0x10)],
        0x100,
    );
    let executable = Executable::parse(&bytes, Machine::X86_64).unwrap();
    assert_eq!(executable.segments().count(), 1);
}

#[test]
fn rejects_files_that_are_not_elf() {
    let mut bytes = kernel_like();
    bytes[0] = b'M';
    assert_eq!(
        Executable::parse(&bytes, Machine::X86_64).unwrap_err(),
        Error::NotElf
    );
    assert_eq!(
        Executable::parse(b"\x7fELF", Machine::X86_64).unwrap_err(),
        Error::Truncated
    );
}

#[test]
fn rejects_32_bit_and_big_endian_images() {
    for (index, value) in [(4, 1), (5, 2)] {
        let mut bytes = kernel_like();
        bytes[index] = value;
        assert_eq!(
            Executable::parse(&bytes, Machine::X86_64).unwrap_err(),
            Error::Unsupported
        );
    }
}

#[test]
fn rejects_object_files_and_other_machines() {
    let mut shared = kernel_like();
    shared[16] = 1;
    assert_eq!(
        Executable::parse(&shared, Machine::X86_64).unwrap_err(),
        Error::NotExecutable
    );
    let mut aarch64 = kernel_like();
    aarch64[18] = 183;
    assert_eq!(
        Executable::parse(&aarch64, Machine::X86_64).unwrap_err(),
        Error::WrongMachine
    );
    assert!(Executable::parse(&aarch64, Machine::Aarch64).is_ok());
    assert_eq!(
        Executable::parse(&kernel_like(), Machine::Aarch64).unwrap_err(),
        Error::WrongMachine
    );
}

/// `bytes` made an image for `machine`.
fn for_machine(mut bytes: Vec<u8>, machine: Machine) -> Vec<u8> {
    bytes[18..20].copy_from_slice(&(machine as u16).to_le_bytes());
    bytes
}

#[test]
fn the_aarch64_values_are_the_abi_s() {
    // EM_AARCH64 and R_AARCH64_RELATIVE in the AArch64 ELF ABI (AAELF64).
    assert_eq!(Machine::Aarch64 as u16, 183);
    assert_eq!(Machine::Aarch64.relative_relocation(), 0x403);
    assert_eq!(Machine::Aarch64.page_size().get(), 4096);
}

#[test]
fn each_machine_applies_only_its_own_relative_relocation() {
    let aarch64 = Machine::Aarch64.relative_relocation();
    let image = for_machine(position_independent(aarch64, 0x1080), Machine::Aarch64);
    let executable = Executable::parse(&image, Machine::Aarch64).unwrap();
    assert_eq!(
        executable.relocations().collect::<Vec<_>>(),
        [(0x1080, 0x10)]
    );
    // R_AARCH64_GLOB_DAT, JUMP_SLOT, IRELATIVE and ABS64, a relative one that
    // names a symbol, x86_64's relative one, and a target outside writable data.
    for (machine, kind, target) in [
        (Machine::X86_64, aarch64, 0x1080),
        (
            Machine::Aarch64,
            Machine::X86_64.relative_relocation(),
            0x1080,
        ),
        (Machine::Aarch64, (1 << 32) | aarch64, 0x1080),
        (Machine::Aarch64, 1025, 0x1080),
        (Machine::Aarch64, 1026, 0x1080),
        (Machine::Aarch64, 1032, 0x1080),
        (Machine::Aarch64, 257, 0x1080),
        (Machine::Aarch64, aarch64, 0x10),
        (Machine::Aarch64, aarch64, 0x1084),
    ] {
        let image = for_machine(position_independent(kind, target), machine);
        assert_eq!(
            Executable::parse(&image, machine).unwrap_err(),
            Error::UnsupportedRelocation,
            "{machine:?} type {kind:#x} at {target:#x}"
        );
    }
}

#[test]
fn rejects_segments_reaching_past_the_file() {
    let bytes = image(0x1000, &[load(CODE, 0x100, 0x1000, 0x1000, 0x1000)], 0x10);
    assert_eq!(
        Executable::parse(&bytes, Machine::X86_64).unwrap_err(),
        Error::SegmentOutsideFile
    );
}

#[test]
fn rejects_segments_larger_on_file_than_in_memory_or_wrapping_around() {
    let larger = image(0x1000, &[load(CODE, 0x100, 0x1000, 0x20, 0x10)], 0x20);
    assert_eq!(
        Executable::parse(&larger, Machine::X86_64).unwrap_err(),
        Error::SegmentOverflow
    );
    let wrapping = image(0x1000, &[load(CODE, 0x100, u64::MAX - 8, 0x10, 0x10)], 0x20);
    assert_eq!(
        Executable::parse(&wrapping, Machine::X86_64).unwrap_err(),
        Error::SegmentOverflow
    );
}

#[test]
fn rejects_overlapping_segments() {
    let bytes = image(
        0x1000,
        &[
            load(CODE, 0x100, 0x1000, 0x10, 0x1000),
            load(DATA, 0x100, 0x1800, 0x10, 0x10),
        ],
        0x20,
    );
    assert_eq!(
        Executable::parse(&bytes, Machine::X86_64).unwrap_err(),
        Error::SegmentsOverlap
    );
}

/// Parses a code segment of `code_size` bytes at 0x1000 and a data segment
/// of `data_size` bytes at `data`, in both orders, and gives whether each
/// order was accepted.
fn code_and_data(code_size: u64, data: u64, data_size: u64) -> [bool; 2] {
    let code = || load(CODE, 0x100, 0x1000, 0x10, code_size);
    let data = || load(DATA, 0x110, data, 0, data_size);
    [[code(), data()], [data(), code()]].map(|headers| {
        match Executable::parse(&image(0x1000, &headers, 0x20), Machine::X86_64) {
            Ok(_) => true,
            Err(error) => {
                assert_eq!(error, Error::SegmentsOverlap);
                false
            }
        }
    })
}

#[test]
fn rejects_segments_that_share_a_page() {
    assert_eq!(code_and_data(0x10, 0x1ff0, 0x10), [false; 2]);
    assert_eq!(code_and_data(0x1001, 0x2000, 0x10), [false; 2]);
    assert_eq!(code_and_data(0x1000, 0x2000, 0x10), [true; 2]);
}

#[test]
fn an_empty_segment_takes_the_page_it_starts_in_unless_it_starts_a_page() {
    assert_eq!(code_and_data(0x10, 0x1800, 0), [false; 2]);
    assert_eq!(code_and_data(0x10, 0x2000, 0), [true; 2]);
}

#[test]
fn rejects_entry_points_outside_executable_code() {
    let in_data = image(
        0x2000,
        &[
            load(CODE, 0x100, 0x1000, 0x10, 0x10),
            load(DATA, 0x100, 0x2000, 0x10, 0x10),
        ],
        0x20,
    );
    assert_eq!(
        Executable::parse(&in_data, Machine::X86_64).unwrap_err(),
        Error::EntryOutsideCode
    );
    let without_segments = image(0x1000, &[], 0);
    assert_eq!(
        Executable::parse(&without_segments, Machine::X86_64).unwrap_err(),
        Error::NoLoadableSegment
    );
}

#[test]
fn rejects_program_header_tables_past_the_end_of_the_file() {
    let mut bytes = kernel_like();
    bytes[56] = 13;
    assert_eq!(
        Executable::parse(&bytes, Machine::X86_64).unwrap_err(),
        Error::Truncated
    );
}

/// `kernel_like` with its two program headers moved to a table of `count`
/// at the end of the file, the rest of them empty.
fn with_program_headers(count: usize) -> Vec<u8> {
    let mut bytes = kernel_like();
    let table = bytes.len();
    let kept = bytes[HEADER_SIZE..HEADER_SIZE + 2 * PROGRAM_HEADER_SIZE].to_vec();
    bytes.extend_from_slice(&kept);
    let end = count
        .checked_mul(PROGRAM_HEADER_SIZE)
        .and_then(|size| size.checked_add(table))
        .unwrap();
    bytes.resize(end, 0);
    bytes[32..40].copy_from_slice(&u64::try_from(table).unwrap().to_le_bytes());
    bytes[56..58].copy_from_slice(&u16::try_from(count).unwrap().to_le_bytes());
    bytes
}

#[test]
fn accepts_exactly_the_bound_of_program_headers() {
    let at_bound = with_program_headers(MAX_PROGRAM_HEADERS);
    let executable = Executable::parse(&at_bound, Machine::X86_64).unwrap();
    assert_eq!(executable.segments().count(), 2);
    assert_eq!(MAX_PROGRAM_HEADERS, 64);
    let most = if cfg!(miri) {
        1_000
    } else {
        usize::from(u16::MAX)
    };
    for count in [MAX_PROGRAM_HEADERS + 1, MAX_PROGRAM_HEADERS * 10, most] {
        let past_bound = with_program_headers(count);
        assert_eq!(
            Executable::parse(&past_bound, Machine::X86_64).unwrap_err(),
            Error::TooManyProgramHeaders
        );
    }
}

#[test]
fn rejects_segments_that_are_both_writable_and_executable() {
    let bytes = image(0x1000, &[load(1 | 2 | 4, 0x100, 0x1000, 0x10, 0x10)], 0x20);
    assert_eq!(
        Executable::parse(&bytes, Machine::X86_64).unwrap_err(),
        Error::WritableCode
    );
}

fn position_independent(kind: u64, target: u64) -> Vec<u8> {
    let mut bytes = image(
        0x10,
        &[
            load(CODE, 0x100, 0, 0x40, 0x40),
            load(DATA, 0x140, 0x1000, 0x60, 0x100),
            Fixture {
                kind: SEGMENT_DYNAMIC,
                flags: 4,
                offset: 0x140,
                address: 0x1000,
                file_size: 0x40,
                memory_size: 0x40,
            },
        ],
        0xa0,
    );
    bytes[16] = 3;
    let words = [
        TAG_RELOCATIONS,
        0x1040,
        TAG_RELOCATIONS_SIZE,
        24,
        TAG_RELOCATION_ENTRY,
        24,
        TAG_END,
        0,
        target,
        kind,
        0x10,
    ];
    for (word, slot) in words
        .iter()
        .zip(bytes[0x140..].as_chunks_mut::<8>().0.iter_mut())
    {
        slot.copy_from_slice(&word.to_le_bytes());
    }
    bytes
}

#[test]
fn the_x86_64_values_are_the_abi_s() {
    assert_eq!(
        Machine::X86_64.relative_relocation(),
        8,
        "R_X86_64_RELATIVE"
    );
    assert_eq!(Machine::X86_64.page_size().get(), 4096);
}

#[test]
fn reads_relative_relocations_of_position_independent_executables() {
    let bytes = position_independent(Machine::X86_64.relative_relocation(), 0x1080);
    let executable = Executable::parse(&bytes, Machine::X86_64).unwrap();
    assert!(executable.relocatable());
    assert_eq!(
        executable.relocations().collect::<Vec<_>>(),
        [(0x1080, 0x10)]
    );
    assert!(
        !Executable::parse(&kernel_like(), Machine::X86_64)
            .unwrap()
            .relocatable()
    );
}

#[test]
fn rejects_other_relocations_and_targets_outside_writable_segments() {
    for (kind, target) in [
        (1, 0x1080),
        (Machine::X86_64.relative_relocation(), 0x10),
        (Machine::X86_64.relative_relocation(), 0x10fc),
        (Machine::X86_64.relative_relocation(), 0x1084),
    ] {
        assert_eq!(
            Executable::parse(&position_independent(kind, target), Machine::X86_64).unwrap_err(),
            Error::UnsupportedRelocation
        );
    }
}

#[test]
fn the_read_only_pages_go_from_the_first_touched_to_the_last_filled() {
    let pages = |address, memory_size| {
        let protected = Fixture {
            kind: super::SEGMENT_READ_ONLY_AFTER_RELOCATION,
            flags: 4,
            offset: 0x100,
            address,
            file_size: 0,
            memory_size,
        };
        let code = load(CODE, 0x100, 0, 0x40, 0x40);
        let mut bytes = image(0x10, &[code, protected], 0x60);
        bytes[16] = 3;
        let executable = Executable::parse(&bytes, Machine::X86_64).unwrap();
        let pages = executable.read_only_pages();
        pages.take(4).collect::<Vec<_>>()
    };
    assert_eq!(pages(0x2000, 0x3000), [0x2000, 0x3000, 0x4000]);
    assert_eq!(pages(0x2ff8, 0x1008), [0x2000, 0x3000]);
    assert_eq!(pages(0x2000, 0x1fff), [0x2000]);
    assert_eq!(pages(0x2000, 0xfff), [0; 0]);
    assert_eq!(pages(0x2000, 0), [0; 0]);
    let last = u64::MAX - 0xfff;
    assert_eq!(pages(last - 0x1000, u64::MAX), [last - 0x1000]);
    assert_eq!(pages(0x2000, u64::MAX), [0x2000, 0x3000, 0x4000, 0x5000]);
    let bytes = position_independent(Machine::X86_64.relative_relocation(), 0x1080);
    let executable = Executable::parse(&bytes, Machine::X86_64).unwrap();
    let mut pages = executable.read_only_pages();
    assert_eq!(pages.next(), None);
}

#[test]
fn finds_the_range_made_read_only_after_relocation() {
    let bytes = position_independent(Machine::X86_64.relative_relocation(), 0x1080);
    let executable = Executable::parse(&bytes, Machine::X86_64).unwrap();
    assert_eq!(executable.read_only_after_relocation(), None);
    let mut bytes = image(
        0x10,
        &[
            load(CODE, 0x100, 0, 0x40, 0x40),
            Fixture {
                kind: super::SEGMENT_READ_ONLY_AFTER_RELOCATION,
                flags: 4,
                offset: 0x100,
                address: 0x2000,
                file_size: 0x10,
                memory_size: 0x30,
            },
        ],
        0x60,
    );
    bytes[16] = 3;
    let executable = Executable::parse(&bytes, Machine::X86_64).unwrap();
    assert_eq!(
        executable.read_only_after_relocation(),
        Some((0x2000, 0x2030))
    );
}

#[test]
fn adjacent_segments_do_not_overlap_in_either_order() {
    let code = || load(CODE, 0x100, 0x1000, 0x10, 0x1000);
    let data = || load(DATA, 0x100, 0x2000, 0x10, 0x10);
    for headers in [[code(), data()], [data(), code()]] {
        assert!(Executable::parse(&image(0x1000, &headers, 0x20), Machine::X86_64).is_ok());
    }
}

#[test]
fn an_entry_point_just_past_the_code_is_rejected() {
    let bytes = image(0x1010, &[load(CODE, 0x100, 0x1000, 0x10, 0x10)], 0x20);
    assert_eq!(
        Executable::parse(&bytes, Machine::X86_64).unwrap_err(),
        Error::EntryOutsideCode
    );
}

#[test]
fn rejects_relocations_the_loaders_do_not_apply() {
    for (tag, value) in [
        (TAG_REL, 0x1040),
        (TAG_TEXT_RELOCATIONS, 0),
        (TAG_PLT_RELOCATIONS, 0x1040),
        (TAG_RELR, 0x1040),
        (TAG_ANDROID_REL, 0x1040),
        (TAG_ANDROID_RELA, 0x1040),
        (TAG_ANDROID_RELR, 0x1040),
        (TAG_FLAGS, FLAG_TEXT_RELOCATIONS),
    ] {
        let mut bytes = position_independent(Machine::X86_64.relative_relocation(), 0x1080);
        bytes[0x170..0x178].copy_from_slice(&tag.to_le_bytes());
        bytes[0x178..0x180].copy_from_slice(&value.to_le_bytes());
        assert_eq!(
            Executable::parse(&bytes, Machine::X86_64).unwrap_err(),
            Error::UnsupportedRelocation,
            "tag {tag}"
        );
    }
    let mut bound_now = position_independent(Machine::X86_64.relative_relocation(), 0x1080);
    bound_now[0x170..0x178].copy_from_slice(&TAG_FLAGS.to_le_bytes());
    bound_now[0x178..0x180].copy_from_slice(&8u64.to_le_bytes());
    assert!(Executable::parse(&bound_now, Machine::X86_64).is_ok());
}

#[test]
fn the_dynamic_table_ends_at_its_end_tag_and_checks_the_entry_size() {
    let mut ended = position_independent(Machine::X86_64.relative_relocation(), 0x1080);
    ended[0x140..0x148].copy_from_slice(&TAG_END.to_le_bytes());
    let executable = Executable::parse(&ended, Machine::X86_64).unwrap();
    assert_eq!(executable.relocations().count(), 0);
    let mut narrow = position_independent(Machine::X86_64.relative_relocation(), 0x1080);
    narrow[0x168..0x170].copy_from_slice(&16u64.to_le_bytes());
    assert_eq!(
        Executable::parse(&narrow, Machine::X86_64).unwrap_err(),
        Error::UnsupportedRelocation
    );
}
