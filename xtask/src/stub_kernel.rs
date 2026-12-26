//! A kernel of four instructions for the `AArch64` scenarios, until the
//! kernel builds for `AArch64` (ARQ-9): an ELF image the loader takes like
//! the real one (position independent, at the kernel's base, with a range
//! made read only after relocation), whose code asks the firmware's PSCI to
//! power the machine off. A boot that ends with QEMU exiting on its own has
//! run the loader's whole handoff, its switch of tables and its jump.

use adkos_elf::Machine;

/// Where the loader requires the kernel image to start.
const KERNEL_BASE: u64 = 0xffff_ffff_8000_0000;
const HEADER_SIZE: usize = 64;
const PROGRAM_HEADER_SIZE: usize = 56;
const CODE_OFFSET: usize = 0x1000;
const POSITION_INDEPENDENT: u16 = 3;
const SEGMENT_LOAD: u32 = 1;
const SEGMENT_READ_ONLY_AFTER_RELOCATION: u32 = 0x6474_e552;
const READ: u32 = 4;
const EXECUTE: u32 = 1;

/// `movz x0, #0x0008`, `movk x0, #0x8400, lsl #16` (PSCI `SYSTEM_OFF`),
/// `hvc #0` (the conduit of QEMU's `virt` board at EL1), and `b .` should
/// the call return.
const CODE: [u32; 4] = [0xd280_0100, 0xf2b0_8000, 0xd400_0002, 0x1400_0000];

/// The image's bytes.
pub fn image() -> Vec<u8> {
    let code: Vec<u8> = CODE.iter().flat_map(|word| word.to_le_bytes()).collect();
    let code_size = code.len() as u64;
    let mut bytes = Vec::with_capacity(CODE_OFFSET + code.len());
    bytes.extend_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1]);
    bytes.resize(16, 0);
    bytes.extend_from_slice(&POSITION_INDEPENDENT.to_le_bytes());
    bytes.extend_from_slice(&(Machine::Aarch64 as u16).to_le_bytes());
    bytes.extend_from_slice(&1_u32.to_le_bytes());
    bytes.extend_from_slice(&KERNEL_BASE.to_le_bytes());
    bytes.extend_from_slice(&(HEADER_SIZE as u64).to_le_bytes());
    bytes.extend_from_slice(&0_u64.to_le_bytes());
    bytes.extend_from_slice(&0_u32.to_le_bytes());
    for half in [HEADER_SIZE, PROGRAM_HEADER_SIZE, 2, 0, 0, 0] {
        bytes.extend_from_slice(&u16::try_from(half).unwrap_or(0).to_le_bytes());
    }
    let code_end = KERNEL_BASE + code_size;
    program_header(
        &mut bytes,
        SEGMENT_LOAD,
        READ | EXECUTE,
        KERNEL_BASE,
        code_size,
    );
    program_header(
        &mut bytes,
        SEGMENT_READ_ONLY_AFTER_RELOCATION,
        READ,
        code_end,
        0,
    );
    bytes.resize(CODE_OFFSET, 0);
    bytes.extend_from_slice(&code);
    bytes
}

fn program_header(bytes: &mut Vec<u8>, kind: u32, flags: u32, address: u64, size: u64) {
    bytes.extend_from_slice(&kind.to_le_bytes());
    bytes.extend_from_slice(&flags.to_le_bytes());
    bytes.extend_from_slice(&(CODE_OFFSET as u64).to_le_bytes());
    bytes.extend_from_slice(&address.to_le_bytes());
    bytes.extend_from_slice(&address.to_le_bytes());
    bytes.extend_from_slice(&size.to_le_bytes());
    bytes.extend_from_slice(&size.to_le_bytes());
    bytes.extend_from_slice(&0x1000_u64.to_le_bytes());
}

#[test]
fn the_loader_takes_the_stub_as_an_aarch64_kernel() {
    let bytes = image();
    let executable = adkos_elf::Executable::parse(&bytes, Machine::Aarch64).unwrap();
    assert!(executable.relocatable());
    assert_eq!(executable.entry(), KERNEL_BASE);
    assert_eq!(executable.span().0, KERNEL_BASE);
    assert!(executable.read_only_after_relocation().is_some());
    assert_eq!(executable.relocations().count(), 0);
    assert!(adkos_elf::Executable::parse(&bytes, Machine::X86_64).is_err());
}
