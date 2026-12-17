//! Coverage: at least 514 code edges
//!
//! The header area of an encrypted disk, as an evil maid may leave it: the
//! fuzzer's bytes are read as the disk's first sectors, as a volume header,
//! and as changes to a real header authenticated under a known key. The
//! readers must not panic, the area must give the newest copy whose
//! checksum holds, and no changed slot header may pass its MAC (the sealer
//! and the sealed blob before it are outside the MAC).
#![no_main]

use std::sync::LazyLock;

use adkos_vault::area;
use adkos_vault::volume::{self, MAX_HEADER, Sealer};
use libfuzzer_sys::fuzz_target;

const KEY: adkos_vault::Key = [7; adkos_vault::KEY];
const BOOT: &[u8] = &[0x0b, 0, 1, 2, 3];
const WRITER: &[u8] = &[0x0c, 0, 9, 8, 7];

/// A header with a boot and a writer record, authenticated under [`KEY`].
static HEADER: LazyLock<Vec<u8>> = LazyLock::new(|| {
    let slots = [
        volume::boot_slot(BOOT).unwrap(),
        volume::writer_slot(WRITER).unwrap(),
    ];
    let slots = volume::encode(&KEY, &slots).unwrap();
    volume::pack(Sealer::Tpm2, &[1, 2, 3], &slots).unwrap()
});

/// Two copies encoded at the fuzzer's generations, a short one and one that
/// fills seven sectors, with its bytes XORed in from a chosen place. The
/// checksum is not keyed, so a change can make a copy that decodes; a copy
/// decodes only as [`area::encode`] writes it, an unchanged copy decodes as
/// written, and the area gives the newest copy that decodes, the first on a
/// tie.
fn check_area(data: &[u8]) {
    let Some((&[g0, g1, g2, g3, h0, h1, h2, h3, at_low, at_high], changes)) =
        data.split_first_chunk::<10>()
    else {
        return;
    };
    let generations = [
        u32::from_le_bytes([g0, g1, g2, g3]),
        u32::from_le_bytes([h0, h1, h2, h3]),
    ];
    let headers: [&[u8]; 2] = [b"first header", &[0x5a; MAX_HEADER]];
    let mut area = [0; 2 * area::COPY];
    for (index, copy) in area.chunks_exact_mut(area::COPY).enumerate() {
        copy.copy_from_slice(&area::encode(generations[index], headers[index]).unwrap());
    }
    let clean = area;
    let at = usize::from(u16::from_le_bytes([at_low, at_high])) % area.len();
    for (byte, change) in area[at..].iter_mut().zip(changes) {
        *byte ^= change;
    }
    let mut best: Option<(usize, u32)> = None;
    for (index, copy) in area.chunks_exact(area::COPY).enumerate() {
        let decoded = area::decode(copy);
        if *copy == clean[index * area::COPY..][..area::COPY] {
            assert_eq!(decoded, Some((generations[index], headers[index])));
        }
        let Some((generation, header)) = decoded else {
            continue;
        };
        let used = area::MAGIC.len() + 6 + header.len() + 48;
        assert_eq!(
            copy[..used],
            area::encode(generation, header).unwrap()[..used],
            "a copy decoded otherwise than it was encoded"
        );
        if best.is_none_or(|(_, newest)| generation > newest) {
            best = Some((index, generation));
        }
    }
    let found = area::newest(&area).map(|newest| (newest.index, newest.generation));
    assert_eq!(found, best);
}

fn check_header(header: &[u8]) {
    let _ = area::kind(header);
    if let Some((sealer, blob, slots)) = volume::unpack(header) {
        assert_eq!(sealer == Sealer::None, blob.is_empty());
        assert_eq!(volume::pack(sealer, blob, slots).as_deref(), Some(header));
    }
    let _ = volume::factors(header);
    let _ = volume::recorded_boot(header);
    let _ = volume::recorded_writer(header);
}

/// The real header with the fuzzer's bytes XORed in from `at`, cut or
/// lengthened to `len`.
fn changed(data: &[u8]) -> Option<Vec<u8>> {
    let (&[at_low, at_high, len_low, len_high], changes) = data.split_first_chunk::<4>()?;
    let mut header = HEADER.clone();
    let at = usize::from(u16::from_le_bytes([at_low, at_high])) % header.len();
    for (byte, change) in header[at..].iter_mut().zip(changes) {
        *byte ^= change;
    }
    header.resize(
        usize::from(u16::from_le_bytes([len_low, len_high])) % (MAX_HEADER + 1),
        0,
    );
    Some(header)
}

fn check_tampering(data: &[u8]) {
    let Some(header) = changed(data) else {
        return;
    };
    let (_, _, slots) = volume::unpack(&HEADER).unwrap();
    let Some((_, _, changed_slots)) = volume::unpack(&header) else {
        return;
    };
    let boot = volume::authentic_boot(changed_slots, &KEY);
    let writer = volume::authentic_writer(changed_slots, &KEY);
    if boot.is_some() || writer.is_some() {
        assert_eq!(changed_slots, slots, "a changed header passed its MAC");
        assert_eq!((boot, writer), (Some(BOOT), Some(WRITER)));
    }
}

fn check_account_record(data: &[u8]) {
    use adkos_vault::account::{RECORD_SIZE, RECORD_VERSION, wrapped};
    let well_formed = data.len() == RECORD_SIZE && data.first() == Some(&RECORD_VERSION);
    assert_eq!(wrapped(data).is_ok(), well_formed);
}

fuzz_target!(|data: &[u8]| {
    check_area(data);
    check_header(data);
    check_tampering(data);
    check_account_record(data);
});
