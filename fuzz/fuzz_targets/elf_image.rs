//! A hostile program image, as the loader reads the kernel and the kernel
//! reads each program from the initrd. The fuzzer's bytes are parsed as they
//! are, and again with the identity fields set so the parser reaches the
//! program headers: up to one more than it takes, near the start. Parsing
//! must not panic, and an accepted image must be safe to load: its segments
//! lie in the file, never share a byte of memory and are never both
//! writable and executable, the entry is code, and every relocation patches
//! eight bytes of a writable segment.
#![no_main]

use adkos_elf::{Executable, Machine, Segment};
use libfuzzer_sys::fuzz_target;

const HEADER: usize = 64;
const TYPE_AT: usize = 16;
const MACHINE_AT: usize = 18;
const PROGRAM_HEADERS_AT: usize = 32;
const PROGRAM_HEADER_ENTRY_SIZE_AT: usize = 54;
const PROGRAM_HEADER_COUNT_AT: usize = 56;
const IDENTITY: [u8; 7] = [0x7f, b'E', b'L', b'F', 2, 1, 1];
const EXECUTABLE: u16 = 2;
const POSITION_INDEPENDENT: u16 = 3;
const PROGRAM_HEADER_SIZE: u16 = 56;
/// One more than the parser takes, so that the bound is crossed too.
const MAX_PROGRAM_HEADERS: u8 = 65;

/// The fuzzer's bytes with a valid identity, type, machine and program
/// header size, the program headers starting within the first 256 bytes and
/// at most [`MAX_PROGRAM_HEADERS`] of them.
fn shaped(data: &[u8]) -> Vec<u8> {
    let mut image = data.to_vec();
    if image.len() < HEADER {
        image.resize(HEADER, 0);
    }
    image[..IDENTITY.len()].copy_from_slice(&IDENTITY);
    let kind = if image[TYPE_AT] & 1 == 0 {
        EXECUTABLE
    } else {
        POSITION_INDEPENDENT
    };
    image[TYPE_AT..TYPE_AT + 2].copy_from_slice(&kind.to_le_bytes());
    let machine = if image[MACHINE_AT] & 1 == 0 {
        Machine::X86_64
    } else {
        Machine::Aarch64
    };
    image[MACHINE_AT..MACHINE_AT + 2].copy_from_slice(&(machine as u16).to_le_bytes());
    let start = u64::from(image[PROGRAM_HEADERS_AT]);
    image[PROGRAM_HEADERS_AT..PROGRAM_HEADERS_AT + 8].copy_from_slice(&start.to_le_bytes());
    image[PROGRAM_HEADER_ENTRY_SIZE_AT..PROGRAM_HEADER_ENTRY_SIZE_AT + 2]
        .copy_from_slice(&PROGRAM_HEADER_SIZE.to_le_bytes());
    let count = u16::from(image[PROGRAM_HEADER_COUNT_AT] % (MAX_PROGRAM_HEADERS + 1));
    image[PROGRAM_HEADER_COUNT_AT..PROGRAM_HEADER_COUNT_AT + 2]
        .copy_from_slice(&count.to_le_bytes());
    image
}

fn lies_in(inner: &[u8], outer: &[u8]) -> bool {
    let outer = outer.as_ptr_range();
    let inner = inner.as_ptr_range();
    outer.start <= inner.start && inner.end <= outer.end
}

fn check_segment(segment: &Segment, image: &[u8]) {
    assert!(lies_in(segment.data, image), "{segment:?}");
    assert!(segment.data.len() as u64 <= segment.memory_size);
    assert!(segment.address.checked_add(segment.memory_size).is_some());
    assert!(!(segment.writable && segment.executable), "{segment:?}");
}

/// The segments lie in the file, never overlap in memory, and the entry is
/// code.
fn check_layout(executable: &Executable, segments: &[Segment], image: &[u8]) {
    assert!(!segments.is_empty());
    for (index, segment) in segments.iter().enumerate() {
        check_segment(segment, image);
        for other in &segments[..index] {
            assert!(
                segment.end() <= other.address || other.end() <= segment.address,
                "{segment:?} overlaps {other:?}"
            );
        }
    }
    let entry = executable.entry();
    assert!(
        segments
            .iter()
            .any(|segment| segment.executable && segment.address <= entry && entry < segment.end()),
        "entry {entry:#x} outside code"
    );
}

/// Every relocation patches eight bytes of a writable segment, and only a
/// position-independent image has any.
fn check_relocations(executable: &Executable, segments: &[Segment]) {
    if !executable.relocatable() {
        assert_eq!(executable.relocations().count(), 0);
    }
    for (target, _) in executable.relocations() {
        assert!(
            segments.iter().any(|segment| segment.writable
                && segment.address <= target
                && target
                    .checked_add(8)
                    .is_some_and(|end| end <= segment.end())),
            "relocation at {target:#x} outside writable data"
        );
    }
}

fn check(image: &[u8]) {
    let machine = if image.get(MACHINE_AT) == Some(&(Machine::X86_64 as u8)) {
        Machine::X86_64
    } else {
        Machine::Aarch64
    };
    let Ok(executable) = Executable::parse(image, machine) else {
        return;
    };
    let segments: Vec<Segment> = executable.segments().collect();
    check_layout(&executable, &segments, image);
    check_relocations(&executable, &segments);
    if let Some((start, end)) = executable.read_only_after_relocation() {
        assert!(start <= end);
    }
}

fuzz_target!(|data: &[u8]| {
    check(data);
    check(&shaped(data));
});
