extern crate std;

mod fpdt;

use std::collections::BTreeMap;
use std::vec::Vec;

use super::*;

const RSDP: u64 = 0xe_0000;
const ROOT: u64 = 0x10_0000;
const FADT: u64 = 0x10_1000;
const MADT: u64 = 0x10_2000;

#[derive(Default)]
struct Memory(BTreeMap<u64, Vec<u8>>);

impl PhysicalMemory for Memory {
    fn read(&self, address: u64, len: usize) -> Option<&[u8]> {
        let (start, bytes) = self.0.range(..=address).next_back()?;
        let offset = usize::try_from(address.checked_sub(*start)?).ok()?;
        bytes.get(offset..offset.checked_add(len)?)
    }
}

fn checksum(bytes: &mut [u8], at: usize) {
    bytes[at] = 0;
    let sum = bytes.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte));
    bytes[at] = 0u8.wrapping_sub(sum);
}

fn sdt(signature: [u8; 4], body: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::from(signature);
    bytes.extend_from_slice(
        &u32::try_from(HEADER.checked_add(body.len()).unwrap())
            .unwrap()
            .to_le_bytes(),
    );
    bytes.resize(HEADER, 0);
    bytes.extend_from_slice(body);
    checksum(&mut bytes, 9);
    bytes
}

fn rsdp(revision: u8, root: u64) -> Vec<u8> {
    let mut bytes = Vec::from(*b"RSD PTR ");
    bytes.resize(RSDP_V2, 0);
    bytes[15] = revision;
    bytes[16..20].copy_from_slice(&u32::try_from(root).unwrap().to_le_bytes());
    bytes[20..24].copy_from_slice(&36u32.to_le_bytes());
    bytes[24..32].copy_from_slice(&root.to_le_bytes());
    checksum(&mut bytes[..RSDP_V1], 8);
    checksum(&mut bytes, 32);
    bytes
}

fn madt(entries: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::from(0xfee0_0000u32.to_le_bytes());
    body.extend_from_slice(&1u32.to_le_bytes());
    for entry in entries {
        body.extend_from_slice(entry);
    }
    sdt(*b"APIC", &body)
}

fn local_apic(id: u8, flags: u32) -> Vec<u8> {
    let mut entry = std::vec![LOCAL_APIC, 8, id, id];
    entry.extend_from_slice(&flags.to_le_bytes());
    entry
}

fn machine(revision: u8, madt_bytes: Vec<u8>) -> Memory {
    let mut memory = Memory::default();
    let root = if revision >= 2 {
        sdt(*b"XSDT", &[FADT.to_le_bytes(), MADT.to_le_bytes()].concat())
    } else {
        sdt(
            *b"RSDT",
            &[
                u32::try_from(FADT).unwrap().to_le_bytes(),
                u32::try_from(MADT).unwrap().to_le_bytes(),
            ]
            .concat(),
        )
    };
    memory.0.insert(RSDP, rsdp(revision, ROOT));
    memory.0.insert(ROOT, root);
    memory.0.insert(FADT, sdt(*b"FACP", &[0; 8]));
    memory.0.insert(MADT, madt_bytes);
    memory
}

fn standard_madt() -> Vec<u8> {
    let io_apic = [IO_APIC, 12, 2, 0, 0, 0, 0xc0, 0xfe, 0, 0, 0, 0];
    let timer = [2, 10, 0, 0, 2, 0, 0, 0, 0, 0];
    let shared = [2, 10, 0, 9, 9, 0, 0, 0, 0x0f, 0];
    madt(&[
        &local_apic(0, 1),
        &local_apic(1, 1),
        &local_apic(2, 0),
        &local_apic(3, 2),
        &io_apic,
        &timer,
        &shared,
    ])
}

fn topology(memory: &Memory, rsdp: u64) -> Result<Topology, Error> {
    super::topology(memory, rsdp, |_| {})
}

#[test]
fn lists_enabled_processors_and_counts_io_apics_through_the_xsdt() {
    let mut ids = Vec::new();
    let topology = super::topology(&machine(2, standard_madt()), RSDP, |id| ids.push(id));
    let topology = topology.unwrap();
    assert_eq!((topology.processors, topology.io_apics), (2, 1));
    assert_eq!(
        topology.controllers[..2],
        [
            Some(super::IoApic {
                id: 2,
                address: 0xfec0_0000,
                base: 0
            }),
            None
        ]
    );
    let route = |gsi, low_active, level| super::Route {
        gsi,
        low_active,
        level,
    };
    assert_eq!(
        topology.isa[..3],
        [
            route(2, false, false),
            route(1, false, false),
            route(2, false, false)
        ]
    );
    assert_eq!(topology.isa[9], route(9, true, true));
    assert_eq!(ids, [0, 1]);
}

#[test]
fn falls_back_to_the_rsdt_on_acpi_1() {
    assert_eq!(
        topology(&machine(0, standard_madt()), RSDP)
            .unwrap()
            .processors,
        2
    );
}

#[test]
fn counts_x2apic_entries_and_requires_an_rsdp() {
    let mut x2apic = std::vec![LOCAL_X2APIC, 16, 0, 0, 8, 0, 0, 0];
    x2apic.extend_from_slice(&1u32.to_le_bytes());
    x2apic.extend_from_slice(&8u32.to_le_bytes());
    let memory = machine(2, madt(&[&x2apic]));
    let mut ids = Vec::new();
    assert!(super::topology(&memory, RSDP, |id| ids.push(id)).is_ok());
    assert_eq!(ids, [8]);
    assert_eq!(topology(&memory, 0), Err(Error::MissingRsdp));
}

#[test]
fn rejects_corrupted_tables() {
    let mut memory = machine(2, standard_madt());
    memory.0.get_mut(&MADT).unwrap()[40] ^= 1;
    assert_eq!(topology(&memory, RSDP), Err(Error::BadChecksum(MADT)));
    let mut memory = machine(2, standard_madt());
    memory.0.get_mut(&RSDP).unwrap()[0] = b'X';
    assert_eq!(topology(&memory, RSDP), Err(Error::BadSignature(RSDP)));
}

#[test]
fn rejects_truncated_madt_entries_and_missing_tables() {
    let broken = madt(&[&[LOCAL_APIC, 1]]);
    assert_eq!(
        topology(&machine(2, broken), RSDP),
        Err(Error::Truncated(MADT))
    );
    let mut memory = machine(2, standard_madt());
    memory.0.remove(&MADT);
    assert_eq!(topology(&memory, RSDP), Err(Error::Unreadable(MADT)));
    assert_eq!(
        topology(&Memory::default(), RSDP),
        Err(Error::Unreadable(RSDP))
    );
}

fn fadt(legacy_port: u32, extended: Option<(u8, u64)>, flags: u32) -> Vec<u8> {
    let mut body = std::vec![0; 244 - HEADER];
    body[PM_TIMER_BLOCK - HEADER..][..4].copy_from_slice(&legacy_port.to_le_bytes());
    body[FADT_FLAGS - HEADER..][..4].copy_from_slice(&flags.to_le_bytes());
    if let Some((space, address)) = extended {
        body[EXTENDED_PM_TIMER - HEADER] = space;
        body[EXTENDED_PM_TIMER - HEADER + 4..][..8].copy_from_slice(&address.to_le_bytes());
    }
    sdt(*b"FACP", &body)
}

fn with_fadt(bytes: Vec<u8>) -> Memory {
    let mut memory = machine(2, standard_madt());
    memory.0.insert(FADT, bytes);
    memory
}

#[test]
fn a_uart_has_no_port_block_the_fadt_gives_the_chipset() {
    let may = |table: &Vec<u8>, ports| uart_may_have_ports(&with_fadt(table.clone()), RSDP, ports);
    let with = |offset: usize, bytes: &[u8]| {
        let mut table = fadt(0, None, 0);
        table.resize(268, 0);
        table[4..8].copy_from_slice(&268_u32.to_le_bytes());
        table[88..94].copy_from_slice(&[4; 6]);
        table[offset..][..bytes.len()].copy_from_slice(bytes);
        checksum(&mut table, 9);
        table
    };
    let mut gas = [0; ADDRESS_SIZE];
    gas[0] = SYSTEM_IO;
    gas[4..6].copy_from_slice(&0x1800_u16.to_le_bytes());
    let legacy = (56..=84).step_by(4).map(|at| with(at, &gas[4..8]));
    let extended = (148..=232).step_by(ADDRESS_SIZE).map(|at| with(at, &gas));
    for (block, table) in legacy.chain(extended).enumerate() {
        for (ports, taken) in [
            ((0x17f8, 8), false),
            ((0x17f0, 16), false),
            ((0x1800, 8), true),
            ((0x1803, 1), true),
            ((0x1804, 1), false),
            ((0x1808, 8), false),
        ] {
            assert_eq!(may(&table, ports), Ok(!taken), "block {block} {ports:x?}");
        }
    }
    let mut both = with(148, &gas);
    both[56..60].copy_from_slice(&0x2000_u32.to_le_bytes());
    checksum(&mut both, 9);
    for first in [0x1800, 0x2000] {
        assert_eq!(may(&both, (first, 8)), Ok(false), "{first:#x}");
    }
    let registers = [116, 244, 256].map(|at| with(at, &gas));
    for table in registers.into_iter().chain([with(48, &gas[4..8])]) {
        assert_eq!(may(&table, (0x1800, 1)), Ok(false));
        assert_eq!(may(&table, (0x1801, 1)), Ok(true));
    }
    let mut unsized_block = with(56, &gas[4..8]);
    unsized_block[88] = 0;
    checksum(&mut unsized_block, 9);
    assert_eq!(may(&unsized_block, (0x1800, 8)), Ok(false));
    assert_eq!(may(&fadt(0, None, 0), (0x3f8, 8)), Ok(true));
    assert_eq!(may(&fadt(0, None, 0), (0xcf8, 8)), Ok(false));
    let none = machine(2, standard_madt());
    assert_eq!(uart_may_have_ports(&none, RSDP, (0x3f8, 8)), Ok(true));
    assert_eq!(uart_may_have_ports(&none, RSDP, (0xcf8, 8)), Ok(false));
    assert!(uart_may_have_ports(&none, 0, (0x3f8, 8)).is_err());
}

#[test]
fn finds_the_registers_of_every_event_timer() {
    let hpet = |space: u8, start: u64| {
        let mut body = [0; 20];
        body[4] = space;
        body[8..16].copy_from_slice(&start.to_le_bytes());
        sdt(*b"HPET", &body)
    };
    let timers = |memory: &Memory| event_timers(memory, RSDP).map(Iterator::collect::<Vec<_>>);
    let mut memory = machine(2, standard_madt());
    assert_eq!(timers(&memory), Ok(Vec::new()));
    memory.0.insert(FADT, hpet(0, 0xfed0_0000));
    memory.0.insert(MADT, hpet(0, 0x1_fed0_1000));
    assert_eq!(timers(&memory), Ok(std::vec![0xfed0_0000, 0x1_fed0_1000]));
    let mut damaged = hpet(0, 0xfed0_0000);
    damaged[44] ^= 1;
    let mut short = hpet(0, 0xfed0_0000);
    short.truncate(51);
    short[4] = 51;
    checksum(&mut short, 9);
    for passed_over in [hpet(1, 0xfed0_0000), hpet(0, 0), damaged, short] {
        memory.0.insert(FADT, passed_over);
        assert_eq!(timers(&memory), Ok(std::vec![0x1_fed0_1000]));
    }
    assert!(event_timers(&memory, 0).is_err());
}

#[test]
fn finds_the_pm_timer_port_and_width() {
    let timer = |bytes| pm_timer(&with_fadt(bytes), RSDP);
    assert_eq!(
        timer(fadt(0x608, None, TIMER_32_BITS)),
        Ok(Some(PmTimer {
            port: FadtPort(0x608),
            wide: true
        }))
    );
    assert_eq!(
        timer(fadt(0x408, Some((SYSTEM_IO, 0x508)), 0)),
        Ok(Some(PmTimer {
            port: FadtPort(0x508),
            wide: false
        }))
    );
    assert_eq!(
        timer(fadt(0x408, Some((0, 0xfed0_0000)), 0)),
        Ok(Some(PmTimer {
            port: FadtPort(0x408),
            wide: false
        }))
    );
}

#[test]
fn finds_the_register_that_restarts_the_machine() {
    let register = |space: u8, port: u64, flags: u32| {
        let mut table = fadt(0, None, flags);
        table[RESET_REGISTER] = space;
        table[RESET_REGISTER + 4..][..8].copy_from_slice(&port.to_le_bytes());
        table[RESET_VALUE] = 6;
        checksum(&mut table, 9);
        table
    };
    let found = |table| reset_register(&with_fadt(table), RSDP);
    let reset = ResetRegister {
        port: FadtPort(0xcf9),
        value: 6,
    };
    let there = register(SYSTEM_IO, 0xcf9, HAS_RESET_REGISTER);
    assert_eq!(found(there.clone()), Ok(Some(reset)));
    assert_eq!(reset.port.number(), 0xcf9);
    let mut short = there;
    short.truncate(RESET_VALUE);
    short[4] = 128;
    checksum(&mut short, 9);
    for none in [
        register(SYSTEM_IO, 0xcf9, !HAS_RESET_REGISTER),
        register(SYSTEM_MEMORY, 0xcf9, HAS_RESET_REGISTER),
        register(2, 0xcf9, HAS_RESET_REGISTER),
        register(SYSTEM_IO, 0, HAS_RESET_REGISTER),
        register(SYSTEM_IO, 0x1_0cf9, HAS_RESET_REGISTER),
        short,
    ] {
        assert_eq!(found(none), Ok(None));
    }
    assert_eq!(reset_register(&machine(2, standard_madt()), RSDP), Ok(None));
    assert!(reset_register(&machine(2, standard_madt()), 0).is_err());
}

#[test]
fn reports_no_pm_timer_when_absent_or_hardware_reduced() {
    let timer = |bytes| pm_timer(&with_fadt(bytes), RSDP);
    assert_eq!(timer(fadt(0, None, 0)), Ok(None));
    assert_eq!(timer(fadt(0x608, None, HARDWARE_REDUCED)), Ok(None));
    assert_eq!(timer(fadt(0, Some((SYSTEM_IO, 0x1_0000)), 0)), Ok(None));
    assert_eq!(pm_timer(&machine(2, standard_madt()), RSDP), Ok(None));
}

#[test]
fn the_fadt_says_whether_there_is_a_keyboard_controller() {
    let with = |revision: u8, boot_flags: u16, flags: u32| {
        let mut bytes = fadt(0, None, flags);
        bytes[FADT_REVISION] = revision;
        bytes[BOOT_FLAGS..][..2].copy_from_slice(&boot_flags.to_le_bytes());
        checksum(&mut bytes, 9);
        keyboard_controller(&with_fadt(bytes), RSDP)
    };
    assert_eq!(with(3, KEYBOARD_CONTROLLER, 0), Ok(true));
    assert_eq!(with(6, 0, 0), Ok(false));
    assert_eq!(with(3, 0, 0), Ok(false));
    assert_eq!(with(2, 0, 0), Ok(true));
    assert_eq!(with(6, KEYBOARD_CONTROLLER, HARDWARE_REDUCED), Ok(false));
    assert_eq!(
        keyboard_controller(&machine(2, standard_madt()), RSDP),
        Ok(true)
    );
    let mut short = sdt(*b"FACP", &[0; BOOT_FLAGS - HEADER]);
    short[FADT_REVISION] = 6;
    checksum(&mut short, 9);
    assert_eq!(keyboard_controller(&with_fadt(short), RSDP), Ok(true));
}

fn unit(flags: u8, base: u64, scopes: &[&[u8]]) -> Vec<u8> {
    let len = scopes.iter().fold(16, |len: usize, scope| {
        len.checked_add(scope.len()).unwrap()
    });
    let mut entry = Vec::from(0u16.to_le_bytes());
    entry.extend_from_slice(&u16::try_from(len).unwrap().to_le_bytes());
    entry.extend_from_slice(&[flags, 0, 0, 0]);
    entry.extend_from_slice(&base.to_le_bytes());
    for scope in scopes {
        entry.extend_from_slice(scope);
    }
    entry
}

fn with_dmar(units: &[Vec<u8>]) -> Memory {
    let mut body = std::vec![47, 1];
    body.resize(12, 0);
    body.extend_from_slice(&[5, 0, 8, 0, 0, 0, 0, 0]);
    for unit in units {
        body.extend_from_slice(unit);
    }
    let mut memory = machine(2, standard_madt());
    memory.0.insert(FADT, sdt(*b"DMAR", &body));
    memory
}

#[test]
fn remapping_units_list_their_registers_and_devices() {
    let endpoint = [1, 8, 0, 0, 0, 2, 3, 1];
    let bridge = [2, 8, 0, 0, 0, 0, 0x1c, 0];
    let behind = [1, 10, 0, 0, 0, 0, 0x1c, 0, 0, 2];
    let io_apic = [3, 8, 0, 0, 7, 0xf0, 0x1f, 0];
    let memory = with_dmar(&[
        unit(
            0,
            0xfed9_0000,
            &[&endpoint, &bridge, &behind, &io_apic, &[1, 3]],
        ),
        unit(1, 0xfed9_1000, &[]),
    ]);
    let mut units = Vec::new();
    assert_eq!(remapping(&memory, RSDP, |unit| units.push(unit)), Ok(true));
    assert_eq!(units.len(), 2);
    assert_eq!(units[0].base, 0xfed9_0000);
    let scopes: Vec<_> = units[0].scopes.clone().flatten().collect();
    assert_eq!(scopes.len(), 4);
    assert_eq!(scopes[3].kind, ScopeKind::IoApic(7));
    let direct = |_| None;
    assert_eq!(scopes[0].kind, ScopeKind::Endpoint);
    assert_eq!(scopes[0].source(direct), Some(0x0219));
    assert_eq!(scopes[1].kind, ScopeKind::Bridge);
    assert_eq!(scopes[1].source(direct), Some(0x00e0));
    assert_eq!(scopes[2].source(direct), None);
    assert_eq!(
        scopes[2].source(|bridge| (bridge == 0x00e0).then_some(5)),
        Some(0x0502)
    );
    assert_eq!(units[0].scopes.clone().last(), Some(None));
    assert!(!units[0].all && units[1].all);
    assert!(!complete(&units[0]) && complete(&units[1]));
    let mut units = Vec::new();
    let memory = with_dmar(&[unit(0, 0, &[&io_apic, &[4, 8, 0, 0, 0, 0, 0xff, 7]])]);
    assert_eq!(remapping(&memory, RSDP, |unit| units.push(unit)), Ok(true));
    let scopes: Vec<_> = units[0].scopes.clone().flatten().collect();
    let kinds: Vec<_> = scopes.iter().map(|scope| scope.kind).collect();
    assert_eq!(kinds, [ScopeKind::IoApic(7), ScopeKind::Hpet(0)]);
    assert_eq!(scopes[1].source(direct), Some(0x00ff));
    assert!(complete(&units[0]));
    assert_eq!(
        remapping(&machine(2, standard_madt()), RSDP, |_| {}),
        Ok(false)
    );
    let mut broken = unit(0, 0, &[]);
    broken[2] = 200;
    assert_eq!(
        remapping(&with_dmar(&[broken]), RSDP, |_| {}),
        Err(Error::Truncated(FADT))
    );
}

fn complete(unit: &RemappingUnit<'_>) -> bool {
    unit.scopes.clone().all(|scope| scope.is_some())
}

#[test]
fn a_unit_whose_devices_cannot_all_be_read_is_incomplete() {
    let endpoint = [1, 8, 0, 0, 0, 0, 3, 0];
    let namespace = [5, 8, 0, 0, 0, 0, 3, 0];
    let complete = |scopes: &[&[u8]]| {
        let memory = with_dmar(&[unit(0, 0, scopes)]);
        let mut units = Vec::new();
        remapping(&memory, RSDP, |unit| units.push(unit)).unwrap();
        complete(&units[0])
    };
    assert!(complete(&[&namespace, &endpoint]));
    assert!(!complete(&[&[1, 6, 0, 0, 0, 0]]));
    assert!(!complete(&[&[2, 9, 0, 0, 0, 0, 1, 0, 2]]));
    assert!(complete(&[&[
        2, 18, 0, 0, 0, 0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 0, 6, 0
    ]]));
    assert!(complete(&[&[3, 6, 0, 0, 0, 0]]));
    assert!(complete(&[&endpoint[..]; 300]));
}

fn tpm(memory: &impl PhysicalMemory, rsdp: u64) -> Result<Option<Tpm>, Error> {
    Ok(tpm_table(memory, rsdp)?.and_then(TpmTable::supported))
}

fn tpm2(method: u32, control: u64) -> Vec<u8> {
    let mut body = std::vec![0; 52 - HEADER];
    body[TPM_START_METHOD - HEADER..].copy_from_slice(&method.to_le_bytes());
    body[4..12].copy_from_slice(&control.to_le_bytes());
    sdt(*b"TPM2", &body)
}

#[test]
fn finds_fifo_crb_and_acpi_started_tpms_and_ignores_other_interfaces() {
    let with = |bytes| {
        let mut memory = machine(2, standard_madt());
        memory.0.insert(FADT, bytes);
        tpm(&memory, RSDP)
    };
    let found = |control, interface| Ok(Some(Tpm { control, interface }));
    assert_eq!(
        with(tpm2(TPM_FIFO, 0)),
        found(TPM_REGISTERS, TpmInterface::Fifo)
    );
    assert_eq!(
        with(tpm2(7, 0xfed4_0040)),
        found(0xfed4_0040, TpmInterface::Crb)
    );
    assert_eq!(with(tpm2(7, 0xfed4_0080)), Ok(None));
    assert_eq!(with(tpm2(7, 0x7fff_0040)), Ok(None));
    assert_eq!(
        with(tpm2(8, 0xfed4_0040)),
        found(0xfed4_0040, TpmInterface::AcpiStart)
    );
    assert_eq!(with(tpm2(15, 0x7fff_0040)), Ok(None));
    assert_eq!(with(tpm2(0, 0xfed4_0040)), Ok(None));
    assert_eq!(with(tpm2(11, 0xfed4_0040)), Ok(None));
    assert_eq!(tpm(&machine(2, standard_madt()), RSDP), Ok(None));
}

#[test]
fn reads_the_start_method_and_control_area_of_an_amd_firmware_tpm() {
    let mut memory = machine(2, standard_madt());
    assert_eq!(tpm_table(&memory, RSDP), Ok(None));
    memory.0.insert(FADT, tpm2(2, 0xfd21_0510));
    let amd_firmware_tpm = TpmTable {
        start_method: 2,
        control_area: 0xfd21_0510,
    };
    assert_eq!(tpm_table(&memory, RSDP), Ok(Some(amd_firmware_tpm)));
    let started_through_acpi = Tpm {
        control: 0xfd21_0510,
        interface: TpmInterface::AcpiStart,
    };
    assert_eq!(tpm(&memory, RSDP), Ok(Some(started_through_acpi)));
}

fn ivhd(kind: u8, base: u64, devices: &[u8]) -> Vec<u8> {
    let header = if kind == 0x10 { 24 } else { 40 };
    let mut block = std::vec![0; header];
    block[0] = kind;
    block[2..4].copy_from_slice(
        &u16::try_from(header.checked_add(devices.len()).unwrap())
            .unwrap()
            .to_le_bytes(),
    );
    block[8..16].copy_from_slice(&base.to_le_bytes());
    block.extend_from_slice(devices);
    block
}

#[test]
fn amd_units_list_their_device_ranges_once() {
    let devices = [
        2, 0x10, 0, 0, 3, 0x00, 1, 0, 4, 0xff, 1, 0, 0x42, 0x08, 0, 0, 0, 0x20, 0, 0, 0x43, 0x00,
        2, 0, 0, 0x30, 0, 0, 4, 0x0f, 2, 0, 0x48, 0, 0, 0, 0, 0xa0, 0, 1, 0x99, 0, 0,
    ];
    let mut body = std::vec![0; 12];
    body.extend(ivhd(0x10, 0xfeb8_0000, &[1, 0, 0, 0]));
    body.extend(ivhd(0x11, 0xfeb8_0000, &devices));
    body.extend(ivhd(0x10, 0xfeb9_0000, &[4, 0, 0, 0]));
    let mut memory = machine(2, standard_madt());
    memory.0.insert(FADT, sdt(*b"IVRS", &body));
    let mut units = Vec::new();
    assert_eq!(
        amd_remapping(&memory, RSDP, |unit| units.push(unit)),
        Ok(true)
    );
    assert_eq!(units.len(), 2);
    assert_eq!((units[0].base, units[0].kind), (0xfeb8_0000, 0x11));
    let devices = |unit: &AmdUnit<'_>| {
        let (mut ranges, mut aliases, mut io_apics) = (Vec::new(), Vec::new(), Vec::new());
        unit.devices(
            |first, last| ranges.push((first, last)),
            |first, last, alias| aliases.push((first, last, alias)),
            |id, source| io_apics.push((id, source)),
        );
        (ranges, aliases, io_apics)
    };
    let (ranges, aliases, io_apics) = devices(&units[0]);
    assert_eq!(
        ranges,
        [
            (0x10, 0x10),
            (0x100, 0x1ff),
            (0x08, 0x08),
            (0x20, 0x20),
            (0x30, 0x30),
            (0x200, 0x20f)
        ]
    );
    assert_eq!(aliases, [(0x08, 0x08, 0x20), (0x200, 0x20f, 0x30)]);
    assert_eq!(io_apics, [(0, 0xa0)]);
    assert_eq!(devices(&units[1]), (Vec::new(), Vec::new(), Vec::new()));
    assert_eq!(
        amd_remapping(&machine(2, standard_madt()), RSDP, |_| {}),
        Ok(false)
    );
    let mut broken = ivhd(0x10, 0, &[]);
    broken[2] = 200;
    let mut body = std::vec![0; 12];
    body.extend(broken);
    memory.0.insert(FADT, sdt(*b"IVRS", &body));
    assert_eq!(
        amd_remapping(&memory, RSDP, |_| {}),
        Err(Error::Truncated(FADT))
    );
}

#[test]
fn a_path_through_bridges_starts_from_the_scope_bus() {
    let behind = [1, 10, 0, 0, 0, 3, 0x1c, 0, 0, 2];
    let memory = with_dmar(&[unit(0, 0, &[&behind])]);
    let mut units = Vec::new();
    assert_eq!(remapping(&memory, RSDP, |unit| units.push(unit)), Ok(true));
    let scope = units[0].scopes.clone().next().flatten().unwrap();
    assert_eq!(
        scope.source(|bridge| (bridge == 0x03e0).then_some(5)),
        Some(0x0502)
    );
}

/// `named` is an ACPI HID device entry: 22 bytes, then a 2-byte UID in
/// string form.
#[test]
fn amd_units_skip_named_devices_and_unknown_blocks() {
    let mut named = std::vec![0; 24];
    named[0] = 0xf0;
    named[20] = 2;
    named[21] = 2;
    named.extend_from_slice(&[2, 0x30, 0, 0]);
    let mut body = std::vec![0; 12];
    body.extend(ivhd(0x10, 0xfeb8_0000, &named));
    body.extend(ivhd(0x10, 0xfeb9_0000, &[1, 0, 0, 0]));
    body.extend(ivhd(0x22, 0xfeba_0000, &[]));
    body.extend(ivhd(0x10, 0xfeb9_0000, &[2, 0x40, 0, 0]));
    let mut memory = machine(2, standard_madt());
    memory.0.insert(FADT, sdt(*b"IVRS", &body));
    let mut units = Vec::new();
    assert_eq!(
        amd_remapping(&memory, RSDP, |unit| units.push(unit)),
        Ok(true)
    );
    let ranges: Vec<Vec<_>> = units
        .iter()
        .map(|unit| {
            let mut ranges = Vec::new();
            unit.devices(
                |first, last| ranges.push((first, last)),
                |_, _, _| {},
                |_, _| {},
            );
            ranges
        })
        .collect();
    assert_eq!(ranges, [[(0x30, 0x30)], [(0, u16::MAX)]]);
}

#[test]
fn pre_boot_dma_protection_is_the_dmar_opt_in_or_the_ivrs_remap_bit() {
    let protection = |signature: [u8; 4], info: &[u8]| {
        let mut body = info.to_vec();
        body.resize(12, 0);
        let mut memory = machine(2, standard_madt());
        memory.0.insert(FADT, sdt(signature, &body));
        pre_boot_dma_protection(&memory, RSDP)
    };
    assert_eq!(protection(*b"DMAR", &[47, 0b101]), Ok(true));
    assert_eq!(protection(*b"DMAR", &[47, 0b011]), Ok(false));
    assert_eq!(protection(*b"IVRS", &[0b10, 0, 0, 0]), Ok(true));
    assert_eq!(protection(*b"IVRS", &[0b01, 0, 0, 0]), Ok(false));
    assert_eq!(protection(*b"DMAR", &[]), Ok(false));
    assert_eq!(
        pre_boot_dma_protection(&machine(2, standard_madt()), RSDP),
        Ok(false)
    );
}

#[test]
fn a_unit_shorter_than_its_header_is_an_error() {
    let mut reserved = unit(0, 0xfed9_2000, &[]);
    reserved[0] = 1;
    let short = [0, 0, 8, 0, 1, 0, 0, 0];
    let units = |entries: &[Vec<u8>]| {
        let mut bases = Vec::new();
        let read = remapping(&with_dmar(entries), RSDP, |unit| bases.push(unit.base));
        (read, bases)
    };
    let full = [reserved, unit(1, 0xfed9_3000, &[])];
    assert_eq!(units(&full), (Ok(true), std::vec![0xfed9_3000]));
    let [reserved, full] = full;
    assert_eq!(
        units(&[reserved, short.to_vec(), full]),
        (Err(Error::Truncated(FADT)), std::vec![0xfed9_3000])
    );
    for kind in [0x10, 0x11, 0x40] {
        let mut block = ivhd(kind, 0xfeb8_0000, &[]);
        block.pop();
        block[2] -= 1;
        let mut body = std::vec![0; 12];
        body.extend(ivhd(0x10, 0xfeb9_0000, &[]));
        body.extend(block);
        let mut memory = machine(2, standard_madt());
        memory.0.insert(FADT, sdt(*b"IVRS", &body));
        let mut bases = Vec::new();
        let read = amd_remapping(&memory, RSDP, |unit| bases.push(unit.base));
        assert_eq!(read, Err(Error::Truncated(FADT)));
        assert_eq!(bases, [0xfeb9_0000]);
    }
}

#[test]
fn a_tpm_table_too_short_for_its_start_method_is_ignored() {
    let mut memory = machine(2, standard_madt());
    let mut short = tpm2(TPM_FIFO, 0);
    short.truncate(TPM_START_METHOD + 2);
    let len = u32::try_from(short.len()).unwrap();
    short[4..8].copy_from_slice(&len.to_le_bytes());
    checksum(&mut short, 9);
    memory.0.insert(FADT, short);
    assert_eq!(tpm(&memory, RSDP), Ok(None));
}

#[test]
fn a_table_may_be_just_a_header_but_not_less() {
    let mut memory = machine(2, standard_madt());
    memory.0.insert(FADT, sdt(*b"TPM2", &[]));
    assert_eq!(tpm(&memory, RSDP), Ok(None));
    let mut stub = sdt(*b"TPM2", &[]);
    stub[4..8].copy_from_slice(&10u32.to_le_bytes());
    memory.0.insert(FADT, stub);
    assert_eq!(tpm(&memory, RSDP), Err(Error::Truncated(FADT)));
}

#[test]
fn a_scope_list_with_a_stray_byte_is_incomplete() {
    let memory = with_dmar(&[unit(0, 0, &[&[1, 8, 0, 0, 0, 0, 3, 0], &[1]])]);
    let mut units = Vec::new();
    remapping(&memory, RSDP, |unit| units.push(unit)).unwrap();
    assert!(!complete(&units[0]));
}

#[test]
fn amd_units_keep_the_order_their_base_first_appears_in() {
    let mut body = std::vec![0; 12];
    body.extend(ivhd(0x10, 0xfeb8_0000, &[]));
    body.extend(ivhd(0x10, 0xfeb9_0000, &[]));
    body.extend(ivhd(0x11, 0xfeb8_0000, &[]));
    let mut memory = machine(2, standard_madt());
    memory.0.insert(FADT, sdt(*b"IVRS", &body));
    let mut units = Vec::new();
    amd_remapping(&memory, RSDP, |unit| units.push((unit.base, unit.kind))).unwrap();
    assert_eq!(units, [(0xfeb8_0000, 0x11), (0xfeb9_0000, 0x10)]);
}

fn with_mcfg(regions: &[(u64, u16, u8, u8)]) -> Memory {
    let mut body = std::vec![0; 8];
    for &(base, segment, first, last) in regions {
        body.extend_from_slice(&base.to_le_bytes());
        body.extend_from_slice(&segment.to_le_bytes());
        body.extend_from_slice(&[first, last, 0, 0, 0, 0]);
    }
    let mut memory = machine(2, standard_madt());
    memory.0.insert(FADT, sdt(*b"MCFG", &body));
    memory
}

#[test]
fn ecam_regions_come_from_the_mcfg_table() {
    let memory = with_mcfg(&[(0xb000_0000, 0, 0, 0xff), (0xc000_0000, 1, 0x80, 0x9f)]);
    let mut regions = Vec::new();
    assert_eq!(ecam(&memory, RSDP, |region| regions.push(region)), Ok(true));
    assert_eq!(
        regions,
        [
            Ecam {
                base: 0xb000_0000,
                segment: 0,
                first_bus: 0,
                last_bus: 0xff
            },
            Ecam {
                base: 0xc000_0000,
                segment: 1,
                first_bus: 0x80,
                last_bus: 0x9f
            },
        ]
    );
    assert_eq!(ecam(&machine(2, standard_madt()), RSDP, |_| {}), Ok(false));
    let mut short = machine(2, standard_madt());
    short.0.insert(FADT, sdt(*b"MCFG", &[0; 8 + 15]));
    assert_eq!(ecam(&short, RSDP, |_| {}), Err(Error::Truncated(FADT)));
}

#[test]
fn other_pci_segments_come_from_ecam_and_both_iommu_kinds() {
    let other = |memory: &Memory| other_pci_segment(memory, RSDP);
    assert_eq!(other(&with_mcfg(&[(0, 0, 0, 0)])), Ok(None));
    assert_eq!(
        other(&with_mcfg(&[(0, 0, 0, 0), (0, 3, 0, 0), (0, 5, 0, 0)])),
        Ok(Some(3))
    );
    let mut intel = unit(1, 0xfed9_0000, &[]);
    intel[6] = 2;
    assert_eq!(other(&with_dmar(&[intel])), Ok(Some(2)));
    let mut amd = ivhd(0x10, 0xfeb8_0000, &[]);
    amd[16] = 4;
    let mut body = std::vec![0; 12];
    body.extend(amd);
    let mut memory = machine(2, standard_madt());
    memory.0.insert(FADT, sdt(*b"IVRS", &body));
    assert_eq!(other(&memory), Ok(Some(4)));
    let mut broken = unit(0, 0, &[]);
    broken[2] = 200;
    assert_eq!(other(&with_dmar(&[broken])), Err(Error::Truncated(FADT)));
    assert_eq!(other_pci_segment(&Memory::default(), 0), Ok(None));
}

#[test]
fn a_segment_hidden_from_the_iommu_parsers_still_counts() {
    let mut short = unit(0, 0xfed9_0000, &[]);
    short.truncate(8);
    short[2] = 8;
    short[6] = 1;
    assert_eq!(other_pci_segment(&with_dmar(&[short]), RSDP), Ok(Some(1)));
    let mut too_short = unit(0, 0, &[]);
    too_short.truncate(6);
    too_short[2] = 6;
    assert_eq!(
        other_pci_segment(&with_dmar(&[too_short]), RSDP),
        Err(Error::Truncated(FADT))
    );
    let ivrs = |blocks: &[Vec<u8>]| {
        let mut body = std::vec![0; 12];
        for block in blocks {
            body.extend(block);
        }
        let mut memory = machine(2, standard_madt());
        memory.0.insert(FADT, sdt(*b"IVRS", &body));
        other_pci_segment(&memory, RSDP)
    };
    let mut short = ivhd(0x10, 0xfeb8_0000, &[]);
    short[0] = 0x11;
    short[16] = 2;
    assert_eq!(ivrs(&[short]), Ok(Some(2)));
    let mut older = ivhd(0x10, 0xfeb8_0000, &[]);
    older[16] = 3;
    assert_eq!(ivrs(&[older, ivhd(0x40, 0xfeb8_0000, &[])]), Ok(Some(3)));
}

#[test]
fn every_mcfg_table_counts() {
    let mut memory = with_mcfg(&[(0xb000_0000, 0, 0, 0xff)]);
    let mut body = std::vec![0; 8];
    body.extend_from_slice(&0xc000_0000_u64.to_le_bytes());
    body.extend_from_slice(&[4, 0, 0, 0xff, 0, 0, 0, 0]);
    memory.0.insert(MADT, sdt(*b"MCFG", &body));
    assert_eq!(other_pci_segment(&memory, RSDP), Ok(Some(4)));
}

fn reserved(base: u64, limit: u64, scopes: &[&[u8]]) -> Vec<u8> {
    let len = scopes.iter().fold(24, |len: usize, scope| {
        len.checked_add(scope.len()).unwrap()
    });
    let mut entry = Vec::from(1u16.to_le_bytes());
    entry.extend_from_slice(&u16::try_from(len).unwrap().to_le_bytes());
    entry.extend_from_slice(&[0; 4]);
    entry.extend_from_slice(&base.to_le_bytes());
    entry.extend_from_slice(&limit.to_le_bytes());
    for scope in scopes {
        entry.extend_from_slice(scope);
    }
    entry
}

#[test]
fn reserved_regions_list_their_range_and_devices() {
    let graphics = [1, 8, 0, 0, 0, 0, 2, 0];
    let usb = [1, 8, 0, 0, 0, 0, 0x14, 0];
    let mut short = reserved(0, 0, &[]);
    short.truncate(20);
    short[2] = 20;
    let memory = with_dmar(&[
        unit(1, 0xfed9_0000, &[]),
        reserved(0x7c00_0000, 0x7fff_ffff, &[&graphics]),
        short,
        reserved(0x3e2e_0000, 0x3e2f_ffff, &[&usb]),
    ]);
    let mut regions = Vec::new();
    assert_eq!(
        reserved_regions(&memory, RSDP, |region| regions.push(region)),
        Ok(true)
    );
    let found: Vec<_> = regions
        .iter()
        .map(|region| {
            let scope = region.scopes.clone().flatten().next().unwrap();
            (region.base, region.limit, scope.source(|_| None))
        })
        .collect();
    assert_eq!(
        found,
        [
            (0x7c00_0000, 0x7fff_ffff, Some(0x0010)),
            (0x3e2e_0000, 0x3e2f_ffff, Some(0x00a0)),
        ]
    );
    assert_eq!(
        reserved_regions(&machine(2, standard_madt()), RSDP, |_| {}),
        Ok(false)
    );
}

#[test]
fn ecam_addresses_cover_only_the_region_buses_and_aligned_dwords() {
    let region = |base, first_bus, last_bus| Ecam {
        base,
        segment: 0,
        first_bus,
        last_bus,
    };
    let base = 0xb000_0000;
    let full = region(base, 0, 0xff);
    assert_eq!(full.config_address(0x0000, 0), Some(base));
    assert_eq!(
        full.config_address(0x0219, 0x104),
        Some(base + (2 << 20) + (3 << 15) + (1 << 12) + 0x104)
    );
    assert_eq!(region(base, 0, 0x3f).config_address(0x4000, 0), None);
    assert_eq!(region(base, 1, 0x3f).config_address(0x00f8, 0), None);
    assert_eq!(full.config_address(0x0100, 0x1000), None);
    assert_eq!(full.config_address(0x0100, 0x102), None);
    assert_eq!(region(u64::MAX, 0, 0xff).config_address(0x0100, 0), None);
}

#[test]
fn segment_zero_reaches_every_bus_of_a_split_mcfg() {
    let limit = 1 << 32;
    let region = |segment, first_bus, last_bus| Ecam {
        base: 0xb000_0000,
        segment,
        first_bus,
        last_bus,
    };
    let mut regions = SegmentZero::default();
    assert!(regions.is_empty());
    assert!(regions.add(region(0, 0x80, 0xff), limit, []));
    assert!(!regions.is_empty());
    assert!(regions.add(region(0, 0, 0x7f), limit, []));
    assert_eq!(regions.config_address(0x00a0, 0), Some(0xb00a_0000));
    assert_eq!(regions.config_address(0x8000, 4), Some(0xb800_0004));
    assert!(
        !regions.add(region(0, 0x70, 0x90), limit, []),
        "overlapping buses"
    );
    assert!(!regions.add(region(1, 0, 0), limit, []), "another segment");
    assert_eq!(
        regions.ranges().collect::<Vec<_>>(),
        [(0xb800_0000, 0x0800_0000), (0xb000_0000, 0x0800_0000)]
    );
}

#[test]
fn segment_zero_refuses_misplaced_and_extra_regions() {
    let region = |base, first_bus, last_bus| Ecam {
        base,
        segment: 0,
        first_bus,
        last_bus,
    };
    let mut regions = SegmentZero::default();
    assert!(
        !regions.add(region(0xb000_0004, 0, 0), u64::MAX, []),
        "unaligned base"
    );
    assert!(
        !regions.add(region(0xb000_0000, 1, 0), u64::MAX, []),
        "buses out of order"
    );
    assert!(
        !regions.add(region(0xfff0_0000, 0, 1), 1 << 32, []),
        "past the limit"
    );
    assert!(
        !regions.add(region(u64::MAX - 0xf_ffff, 0, 0xff), u64::MAX, []),
        "overflow"
    );
    for bus in (0..=u8::MAX).take(MAX_SEGMENT_ZERO_REGIONS) {
        assert!(regions.add(region(0xb000_0000, bus, bus), u64::MAX, []));
    }
    assert!(
        !regions.add(region(0xb000_0000, 0xf0, 0xff), u64::MAX, []),
        "no room"
    );
    assert!(regions.config_address(0x0700, 0).is_some());
    assert_eq!(regions.config_address(0x0800, 0), None);
}

fn spcr(interface: u8, space: u8, width: u8, access: u8, address: u64, baud: u8) -> Vec<u8> {
    let mut body = std::vec![0u8; 80 - HEADER];
    body[0] = interface;
    body[4..8].copy_from_slice(&[space, width, 0, access]);
    body[8..16].copy_from_slice(&address.to_le_bytes());
    body[52 - HEADER] = 1;
    body[53 - HEADER] = 4;
    body[58 - HEADER] = baud;
    sdt(*b"SPCR", &body)
}

fn with_spcr(table: Vec<u8>) -> Memory {
    let mut memory = machine(2, standard_madt());
    memory.0.insert(MADT, table);
    memory
}

#[test]
fn the_console_uart_comes_from_the_spcr_table() {
    use spcr::{Uart, UartRegisters, console_uart};
    let ports = with_spcr(spcr(0, 1, 8, 1, 0x3f8, 7));
    assert_eq!(
        console_uart(&ports, RSDP),
        Ok(Some(Uart {
            registers: UartRegisters::Ports(0x3f8),
            divisor: Some(1),
            line: Some(4),
        }))
    );
    let byte_access = with_spcr(spcr(0x12, 0, 32, 1, 0xfe03_2000, 0));
    assert!(matches!(
        console_uart(&byte_access, RSDP),
        Ok(Some(Uart {
            registers: UartRegisters::Memory { stride: 4, .. },
            ..
        }))
    ));
    let memory = with_spcr(spcr(0x12, 0, 32, 3, 0xfe03_2000, 0));
    assert_eq!(
        console_uart(&memory, RSDP),
        Ok(Some(Uart {
            registers: UartRegisters::Memory {
                address: 0xfe03_2000,
                stride: 4,
            },
            divisor: None,
            line: Some(4),
        }))
    );
    assert_eq!(console_uart(&machine(2, standard_madt()), RSDP), Ok(None));
    let mut apic_only = spcr(0, 1, 8, 1, 0x3f8, 7);
    apic_only[52] = 2;
    checksum(&mut apic_only, 9);
    let uart = console_uart(&with_spcr(apic_only), RSDP).unwrap().unwrap();
    assert_eq!(uart.line, None);
}

#[test]
fn the_spcr_table_names_no_uart_it_cannot_reach() {
    use spcr::console_uart;
    let refused = [
        spcr(0x03, 0, 32, 3, 0x0900_0000, 7),
        spcr(0, 1, 8, 1, 0, 7),
        spcr(0, 1, 8, 1, 0xfffa, 7),
        spcr(0, 1, 8, 1, 0x1_0000, 7),
        spcr(0x12, 1, 32, 3, 0x3f8, 7),
        spcr(0x12, 0, 16, 2, 0xfe03_2000, 7),
        spcr(0x12, 0, 0, 2, 0xfe03_2000, 7),
        spcr(0x12, 0, 32, 3, u64::MAX - 8, 7),
        spcr(0, 2, 8, 1, 0x3f8, 7),
        spcr(0x12, 0, 32, 3, 0, 7),
    ];
    for table in refused {
        assert_eq!(
            console_uart(&with_spcr(table.clone()), RSDP),
            Ok(None),
            "{table:?}"
        );
    }
    let mut short = spcr(0, 1, 8, 1, 0x3f8, 7);
    short.truncate(48);
    let len = u32::try_from(short.len()).unwrap();
    short[4..8].copy_from_slice(&len.to_le_bytes());
    checksum(&mut short, 9);
    assert_eq!(console_uart(&with_spcr(short), RSDP), Ok(None));
}

#[test]
fn an_spcr_table_ending_at_its_base_address_still_names_the_uart() {
    use spcr::{UartRegisters, console_uart};
    let mut table = spcr(0, 1, 8, 1, 0x3f8, 7);
    table.truncate(52);
    table[4..8].copy_from_slice(&52u32.to_le_bytes());
    checksum(&mut table, 9);
    let uart = console_uart(&with_spcr(table), RSDP).unwrap().unwrap();
    assert_eq!(uart.registers, UartRegisters::Ports(0x3f8));
    assert_eq!((uart.divisor, uart.line), (None, None));
}

#[test]
fn an_spcr_line_past_the_pc_at_lines_is_left_out() {
    use spcr::console_uart;
    let line = |irq: u8| {
        let mut table = spcr(0, 1, 8, 1, 0x3f8, 7);
        table[53] = irq;
        checksum(&mut table, 9);
        console_uart(&with_spcr(table), RSDP).unwrap().unwrap().line
    };
    assert_eq!(line(15), Some(15));
    assert_eq!(line(16), None);
}

#[test]
fn the_spcr_baud_rate_gives_the_divisor_of_its_clock() {
    use spcr::console_uart;
    let divisor = |revision: u8, baud: u8, clock: u32, precise: u32| {
        let mut table = spcr(0, 1, 8, 1, 0x3f8, baud);
        table[8] = revision;
        table[76..80].copy_from_slice(&clock.to_le_bytes());
        table.resize(88, 0);
        table[80..84].copy_from_slice(&precise.to_le_bytes());
        table[4..8].copy_from_slice(&88u32.to_le_bytes());
        checksum(&mut table, 9);
        console_uart(&with_spcr(table), RSDP)
            .unwrap()
            .unwrap()
            .divisor
    };
    assert_eq!(divisor(2, 3, 0, 0), Some(12));
    assert_eq!(divisor(2, 4, 0, 0), Some(6));
    assert_eq!(
        divisor(2, 6, 48_000_000, 0),
        Some(2),
        "no clock before revision 3"
    );
    assert_eq!(divisor(3, 7, 48_000_000, 0), Some(26));
    assert_eq!(divisor(3, 7, 1, 0), None);
    assert_eq!(divisor(3, 3, u32::MAX, 0), Some(27_962));
    assert_eq!(divisor(3, 5, 0, 0), None);
    assert_eq!(
        divisor(3, 7, 0, 1_500_000),
        Some(1),
        "no precise rate before revision 4"
    );
    assert_eq!(divisor(4, 7, 48_000_000, 1_500_000), Some(2));
    assert_eq!(divisor(4, 0, 0, 0), None);
}

#[test]
fn two_regions_cannot_share_configuration_space() {
    let ecam = |base, bus| Ecam {
        base,
        segment: 0,
        first_bus: bus,
        last_bus: bus,
    };
    let mut zero = SegmentZero::EMPTY;
    assert!(zero.add(ecam(0xb000_0000, 1), 1 << 32, []));
    assert!(
        !zero.add(ecam(0xaff0_0000, 2), 1 << 32, []),
        "bus 2 would reach bus 1's registers at 0xb010_0000"
    );
    assert!(zero.add(ecam(0xb000_0000, 2), 1 << 32, []));
    assert_ne!(
        zero.config_address(0x0100, 0),
        zero.config_address(0x0200, 0)
    );
}

#[test]
fn a_table_with_a_region_for_every_bus_keeps_only_the_first() {
    let ecam = |bus| Ecam {
        base: 0xb000_0000,
        segment: 0,
        first_bus: bus,
        last_bus: bus,
    };
    let mut zero = SegmentZero::EMPTY;
    let kept = (0..=u8::MAX).filter(|&bus| zero.add(ecam(bus), 1 << 32, []));
    assert_eq!(kept.collect::<Vec<_>>(), [0, 1, 2, 3, 4, 5, 6, 7]);
    assert_eq!(zero.ranges().count(), MAX_SEGMENT_ZERO_REGIONS);
}

#[test]
fn a_region_in_low_memory_or_in_ram_is_refused() {
    let ecam = |base, first_bus, last_bus| Ecam {
        base,
        segment: 0,
        first_bus,
        last_bus,
    };
    let ram = [(0, 0x8000_0000), (0x1_0000_0000, 0x2_0000_0000)];
    let mut zero = SegmentZero::EMPTY;
    assert!(!zero.add(ecam(0, 0, 0), 1 << 32, []), "page zero");
    assert!(!zero.add(ecam(0, 0, 0xff), u64::MAX, []), "the first MiB");
    assert!(
        zero.add(ecam(0, 1, 1), u64::MAX, []),
        "bus 1 starts at 1 MiB"
    );
    let mut zero = SegmentZero::EMPTY;
    assert!(
        !zero.add(ecam(0x7ff0_0000, 0, 0), 1 << 32, ram),
        "last MiB of RAM"
    );
    assert!(
        !zero.add(ecam(0x7000_0000, 0, 0xff), 1 << 32, ram),
        "inside RAM"
    );
    assert!(
        !zero.add(ecam(0x7ff0_0000, 0, 1), 1 << 32, ram),
        "crosses RAM's end"
    );
    assert!(
        zero.add(ecam(0x8000_0000, 0, 0xff), 1 << 32, ram),
        "right after RAM"
    );
    let mut zero = SegmentZero::EMPTY;
    assert!(
        zero.add(ecam(0xf000_0000, 0, 0xff), u64::MAX, ram),
        "ends where RAM starts"
    );
    let mut zero = SegmentZero::EMPTY;
    assert!(
        !zero.add(ecam(0xf800_0000, 0, 0xff), u64::MAX, ram),
        "runs into high RAM"
    );
    let mut zero = SegmentZero::EMPTY;
    assert!(
        zero.add(ecam(0x7000_0000, 0x80, 0xff), 1 << 32, [(0, 0x7800_0000)]),
        "only the buses' own registers count, not the gap from bus 0"
    );
    assert_eq!(
        zero.ranges().collect::<Vec<_>>(),
        [(0x7800_0000, 0x0800_0000)]
    );
}

#[test]
fn a_uart_lies_only_among_expansion_or_pci_ports() {
    use crate::registers::may_hold_uart_ports;

    for first in [0x3f8, 0x2f8, 0x100, 0x1000, 0x3060, 0xfff8] {
        assert!(may_hold_uart_ports(first, 8), "{first:#x}");
    }
    for first in [
        0, 0x20, 0x60, 0xf8, 0x400, 0x4d0, 0xcf8, 0xff8, 0x3f9, 0xffff,
    ] {
        assert!(!may_hold_uart_ports(first, 8), "{first:#x}");
    }
    assert!(!may_hold_uart_ports(0x3f8, 0));
    assert!(!may_hold_uart_ports(0x200, 0x400));
    for first in 0..=u16::MAX {
        let port = u32::from(first);
        let allowed = port % 8 == 0 && ((0x100..0x400).contains(&port) || port >= 0x1000);
        assert_eq!(may_hold_uart_ports(first, 8), allowed, "{first:#x}");
    }
}

#[test]
fn register_blocks_fit_only_between_memory_and_below_the_limit() {
    use crate::registers::{LOW_MEMORY, may_hold_registers, overlap};
    let ram = [(0x10_0000, 0x20_0000)];
    assert!(may_hold_registers(0x20_0000, 0x20_1000, 1 << 32, ram));
    assert!(!may_hold_registers(0x1f_f000, 0x20_1000, 1 << 32, ram));
    assert!(
        !may_hold_registers(0x30_0000, 0x30_0000, 1 << 32, []),
        "empty"
    );
    assert!(
        !may_hold_registers(0x30_1000, 0x30_0000, 1 << 32, []),
        "backwards"
    );
    assert!(!may_hold_registers(LOW_MEMORY - 1, LOW_MEMORY, 1 << 32, []));
    assert!(may_hold_registers(
        LOW_MEMORY,
        LOW_MEMORY + 1,
        LOW_MEMORY + 1,
        []
    ));
    assert!(!may_hold_registers(
        LOW_MEMORY,
        LOW_MEMORY + 2,
        LOW_MEMORY + 1,
        []
    ));
    assert!(overlap((0, 2), (1, 3)) && overlap((1, 3), (0, 2)));
    assert!(!overlap((0, 1), (1, 2)) && !overlap((1, 2), (0, 1)));
}

#[test]
fn a_register_block_stands_apart_only_from_blocks_it_does_not_touch() {
    use crate::registers::stands_apart;
    let unit = (0xfed9_0000, 0x1000);
    let apart = |start, size| stands_apart((start, size), [(0xfec0_0000, 0x1000), unit]);
    assert!(apart(0xfed8_c000, 0x4000));
    assert!(apart(0xfed9_1000, 0x1000));
    assert!(!apart(0xfed8_d000, 0x4000));
    assert!(!apart(0xfed8_f000, 0x4000));
    assert!(!apart(0xfed9_0fff, 1));
    assert!(!apart(0xfed9_0000, 0x1000));
    assert!(!apart(0xfec0_0400, 0x400));
    assert!(!apart(0, u64::MAX));
    assert!(stands_apart(unit, []));
}

#[test]
fn a_register_lies_whole_and_aligned_inside_its_block() {
    use crate::registers::register_at;

    let block = (0x1004, 0x0c);
    assert_eq!(register_at(block, 0, 4), Some(0x1004));
    assert_eq!(register_at(block, 8, 4), Some(0x100c));
    assert_eq!(register_at(block, 11, 1), Some(0x100f));
    assert_eq!(register_at(block, 4, 8), Some(0x1008));

    assert_eq!(register_at(block, 0, 8), None);
    assert_eq!(register_at(block, 2, 4), None);
    assert_eq!(register_at(block, 9, 4), None);
    assert_eq!(register_at(block, 12, 4), None);
    assert_eq!(register_at(block, 12, 1), None);
    assert_eq!(register_at(block, usize::MAX, 1), None);
    assert_eq!(register_at((usize::MAX, usize::MAX), 1, 1), None);
    assert_eq!(register_at((0, 0), 0, 1), None);
}
