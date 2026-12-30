use super::{AmdUnit, Scopes, parse_fadt, parse_madt};

#[kani::proof]
#[kani::unwind(5)]
fn dmar_device_scopes_from_firmware_never_overrun() {
    let bytes: [u8; 18] = kani::any();
    let len = kani::any_where(|len: &usize| *len <= 18);
    let scopes = Scopes {
        bytes: &bytes[..len],
    };
    for scope in scopes.flatten() {
        assert!(!scope.path.is_empty() && scope.path.len() <= (len - 6) / 2);
    }
}

#[kani::proof]
fn fadt_timer_ports_are_never_zero() {
    let table: [u8; 224] = kani::any();
    let len = kani::any_where(|len: &usize| *len <= 224);
    if let Some(timer) = parse_fadt(&table[..len]) {
        assert_ne!(timer.port.number(), 0);
    }
}

#[kani::proof]
#[kani::unwind(18)]
fn hostile_madt_entries_never_overrun() {
    let table: [u8; 68] = kani::any();
    let len = kani::any_where(|len: &usize| *len <= 68);
    let mut seen = 0u32;
    if let Ok(topology) = parse_madt(&table[..len], 0, |_| seen += 1) {
        assert_eq!(topology.processors, seen);
        assert!(topology.processors as usize <= len.saturating_sub(44) / 8);
        assert!(topology.io_apics as usize <= len.saturating_sub(44) / 12);
    }
}

#[kani::proof]
#[kani::unwind(10)]
fn ivrs_device_entries_from_firmware_never_overrun() {
    let bytes: [u8; 24] = kani::any();
    let len = kani::any_where(|len: &usize| *len <= 24);
    let unit = AmdUnit {
        base: 0,
        segment: 0,
        kind: 0x10,
        entries: &bytes[..len],
    };
    unit.devices(
        |first, last| assert!(first <= last),
        |first, last, _| assert!(first <= last),
        |_, _| {},
    );
}
