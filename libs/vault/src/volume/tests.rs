extern crate std;

use std::vec::Vec;

use super::*;

/// The functions under test, with their secrets shown so tests can compare them.
fn open_shown(
    header: &[u8],
    factor: Factor,
    secret: &[u8],
    machine: &[u8],
    cost: Cost,
) -> Option<Key> {
    super::open(header, factor, secret, machine, cost)
        .ok()
        .map(|key| *key.expose())
}

fn code_text_shown(code: &[u8; super::CODE]) -> [u8; CODE_TEXT] {
    *super::code_text(code).expose()
}

const CHEAP: Cost = Cost {
    memory_kib: if cfg!(miri) { 8 } else { 64 },
    passes: 1,
    lanes: 1,
};
const TPM: [u8; 32] = [3; 32];
const KEY: Key = [7; crate::KEY];
const PIN: &[u8] = b"pin4adkos";
const CODE: &[u8] = b"recovery code";

fn desktop() -> Vec<u8> {
    let pin = slot(Factor::TpmPin, PIN, &TPM, &[1; WRAP_RANDOM], &KEY, CHEAP).unwrap();
    let code = slot(Factor::Recovery, CODE, &TPM, &[2; WRAP_RANDOM], &KEY, CHEAP).unwrap();
    encode(&KEY, &[pin, code]).unwrap()
}

/// What [`parse_code`] reads, to compare.
fn parsed(text: &[u8]) -> Option<[u8; super::CODE]> {
    super::parse_code(text).map(|code| *code.expose())
}

#[test]
fn the_pin_slot_needs_both_the_pin_and_the_tpm() {
    let header = desktop();
    assert_eq!(
        open_shown(&header, Factor::TpmPin, PIN, &TPM, CHEAP),
        Some(KEY)
    );
    assert_eq!(
        open_shown(&header, Factor::TpmPin, b"pin4adkoz", &TPM, CHEAP),
        None
    );
    assert_eq!(
        open_shown(&header, Factor::TpmPin, PIN, &[4; 32], CHEAP),
        None
    );
    assert_eq!(open_shown(&header, Factor::TpmPin, PIN, &[], CHEAP), None);
    assert_eq!(open_shown(&header, Factor::Pin, PIN, &[], CHEAP), None);
}

#[test]
fn the_recovery_code_opens_without_the_tpm() {
    let header = desktop();
    assert_eq!(
        open_shown(&header, Factor::Recovery, CODE, &[], CHEAP),
        Some(KEY)
    );
    assert_eq!(
        open_shown(&header, Factor::Recovery, CODE, &[9; 32], CHEAP),
        Some(KEY)
    );
    assert_eq!(
        open_shown(&header, Factor::Recovery, PIN, &TPM, CHEAP),
        None
    );
}

#[test]
fn no_slot_opens_with_the_tpm_alone_or_a_weak_pin() {
    let random = [1; WRAP_RANDOM];
    assert!(slot(Factor::TpmPin, PIN, &[], &random, &KEY, CHEAP).is_none());
    assert!(slot(Factor::TpmNetwork, b"", &TPM, &random, &KEY, CHEAP).is_none());
    assert!(slot(Factor::Escrow, b"", &[], &random, &KEY, CHEAP).is_none());
    assert!(slot(Factor::Pin, b"12345678", &[], &random, &KEY, CHEAP).is_none());
    assert!(slot(Factor::Pin, b"abc1234", &[], &random, &KEY, CHEAP).is_none());
    let pin = slot(Factor::Pin, PIN, &TPM, &random, &KEY, CHEAP).unwrap();
    let header = encode(&KEY, &[pin]).unwrap();
    assert_eq!(open_shown(&header, Factor::Pin, PIN, &[], CHEAP), Some(KEY));
    assert_eq!(
        open_shown(&header, Factor::TpmNetwork, b"", &TPM, CHEAP),
        None
    );
}

#[test]
fn a_changed_header_opens_nothing() {
    let header = desktop();
    for at in [MAGIC.len(), MAGIC.len() + 2, header.len() - 1] {
        let mut changed = header.clone();
        changed[at] ^= 1;
        assert_eq!(
            open_shown(&changed, Factor::Recovery, CODE, &[], CHEAP),
            None,
            "byte {at}"
        );
    }
    let mut longer = header.clone();
    longer.push(0);
    assert_eq!(
        open_shown(&longer, Factor::Recovery, CODE, &[], CHEAP),
        None
    );
    let other = [8; crate::KEY];
    let pin = slot(Factor::TpmPin, PIN, &TPM, &[1; WRAP_RANDOM], &KEY, CHEAP).unwrap();
    let swapped = encode(&other, &[pin]).unwrap();
    assert_eq!(open_shown(&swapped, Factor::TpmPin, PIN, &TPM, CHEAP), None);
}

#[test]
fn unknown_or_reserved_slots_are_skipped() {
    let header = desktop();
    assert_eq!(factors(&header), [Factor::TpmPin, Factor::Recovery]);
    let network = [Factor::TpmNetwork as u8, 1, 4, 0, 1, 2, 3, 4].to_vec();
    let future = [Factor::TpmPin as u8, 2, 0, 0].to_vec();
    let code = slot(Factor::Recovery, CODE, &[], &[2; WRAP_RANDOM], &KEY, CHEAP).unwrap();
    let mixed = encode(&KEY, &[network, future, code]).unwrap();
    assert_eq!(factors(&mixed), [Factor::Recovery]);
    assert_eq!(
        open_shown(&mixed, Factor::Recovery, CODE, &[], CHEAP),
        Some(KEY)
    );
    assert!(factors(&mixed[..mixed.len() - 1]).is_empty());
    assert!(factors(&mixed[1..]).is_empty());
    assert!(encode(&KEY, &[]).is_none());
    assert!(encode(&KEY, &[[1, 1, 9, 0].to_vec()]).is_none());
    assert!(encode(&KEY, &[[1, 1, 0].to_vec(), [0].to_vec()]).is_none());
}

fn sample_code() -> [u8; super::CODE] {
    core::array::from_fn(|at| u8::try_from(at).unwrap().wrapping_mul(37))
}

#[test]
fn codes_show_checked_groups_and_parse_back() {
    let code = sample_code();
    let text = code_text_shown(&code);
    assert_eq!(text.len(), 79);
    let groups: Vec<&[u8]> = text.split(|&byte| byte == b'-').collect();
    assert_eq!(groups.len(), 8);
    assert!(groups.iter().all(|group| group.len() == 9));
    assert_eq!(&groups[0][..8], b"00254a6f");
    assert_eq!(parsed(&text), Some(code));
    assert_eq!(parsed(&text.to_ascii_uppercase()), Some(code));
    assert_eq!(
        parsed(&code_text_shown(&[0; super::CODE])),
        Some([0; super::CODE])
    );
    assert_eq!(parsed(&text[..78]), None);
    assert_eq!(parsed(&[&text[..], b"0"].concat()), None);
    let mut moved = text;
    moved.swap(8, 9);
    assert_eq!(parsed(&moved), None);
    let mut wrong = text;
    wrong[0] = b'g';
    assert_eq!(parsed(&wrong), None);
}

#[test]
fn a_typo_in_any_group_is_caught() {
    let text = code_text_shown(&sample_code());
    for at in (0..text.len()).filter(|&at| text[at] != b'-') {
        for digit in b"0123456789abcdef"
            .iter()
            .filter(|&&digit| digit != text[at])
        {
            let mut typo = text;
            typo[at] = *digit;
            assert_eq!(parsed(&typo), None, "{at} {digit}");
        }
        let next = at + 1;
        if next < text.len() && text[next] != b'-' && text[next] != text[at] {
            let mut swapped = text;
            swapped.swap(at, next);
            let pair = [text[at], text[next]];
            if pair != *b"0f" && pair != *b"f0" {
                assert_eq!(parsed(&swapped), None, "swap at {at}");
            }
        }
    }
}

#[test]
fn headers_pack_the_sealer_and_its_blob_before_the_slots() {
    let slots = desktop();
    let header = pack(Sealer::Tpm2, b"sealed blob", &slots).unwrap();
    assert_eq!(header[0], 1);
    assert_eq!(
        unpack(&header),
        Some((Sealer::Tpm2, &b"sealed blob"[..], &slots[..]))
    );
    let bare = pack(Sealer::None, &[], &slots).unwrap();
    assert_eq!(bare[0], 0);
    assert_eq!(unpack(&bare), Some((Sealer::None, &[][..], &slots[..])));
    assert_eq!(
        open_shown(unpack(&bare).unwrap().2, Factor::Recovery, CODE, &[], CHEAP),
        Some(KEY)
    );
    assert!(pack(Sealer::Tpm2, &[0; MAX_HEADER], &[]).is_none());
    assert!(pack(Sealer::Tpm2, &[0; MAX_HEADER - 3], &[]).is_some());
    assert!(pack(Sealer::Tpm2, &[0; MAX_HEADER - 2], &[]).is_none());
    assert_eq!(unpack(&[1, 5, 0, 1, 2]), None);
    assert_eq!(unpack(&[1, 1]), None);
    assert_eq!(unpack(&[]), None);
    assert_eq!(unpack(&[0; MAX_HEADER + 1]), None);
}

#[test]
fn an_unknown_sealer_is_refused() {
    let header = pack(Sealer::Tpm2, b"sealed blob", &desktop()).unwrap();
    for byte in [2, 3, 0x80, u8::MAX] {
        let mut unknown = header.clone();
        unknown[0] = byte;
        assert_eq!(unpack(&unknown), None, "sealer {byte}");
    }
}

#[test]
fn nothing_sealed_holds_no_blob() {
    let slots = desktop();
    assert_eq!(pack(Sealer::None, b"sealed blob", &slots), None);
    let mut header = pack(Sealer::Tpm2, b"sealed blob", &slots).unwrap();
    header[0] = Sealer::None as u8;
    assert_eq!(unpack(&header), None);
}

#[test]
fn a_seal_holds_a_blob() {
    let slots = desktop();
    assert_eq!(pack(Sealer::Tpm2, &[], &slots), None);
    let mut header = pack(Sealer::None, &[], &slots).unwrap();
    header[0] = Sealer::Tpm2 as u8;
    assert_eq!(unpack(&header), None);
}

#[test]
fn eight_slots_and_a_network_slot_fit_the_header() {
    let slot_header = MAGIC.len() + 1 + MAX_SLOTS * (4 + crate::RECORD) + TAG;
    let network_slot = 1200;
    assert!(3 + 498 + slot_header + network_slot <= MAX_HEADER);
}

#[test]
fn a_tpm_disk_with_its_records_and_a_network_slot_fits_the_header() {
    let records = (4 + MAX_BOOT) + (4 + MAX_WRITER) + (4 + 1) + (4 + MAX_WRITER_KEY);
    let slots = 2 * (4 + crate::RECORD) + 1200;
    let slot_header = MAGIC.len() + 1 + slots + records + TAG;
    assert!(3 + 498 + slot_header <= MAX_HEADER);
}

/// A volume with a PIN slot for `pin` and a recovery slot for `code`.
fn volume(factor: Factor, pin: &[u8], code: &[u8; super::CODE]) -> Vec<u8> {
    let pin = slot(factor, pin, &TPM, &[1; WRAP_RANDOM], &KEY, CHEAP).unwrap();
    let code = slot(Factor::Recovery, code, &[], &[2; WRAP_RANDOM], &KEY, CHEAP).unwrap();
    encode(&KEY, &[pin, code]).unwrap()
}

#[test]
fn the_disk_password_proves_the_owner_only_with_its_tpm() {
    let header = volume(Factor::TpmPin, PIN, &sample_code());
    assert!(proves_owner(&header, PIN, Some(&TPM), CHEAP).is_ok());
    assert!(proves_owner(&header, PIN, Some(&[4; 32]), CHEAP).is_err());
    assert!(proves_owner(&header, PIN, None, CHEAP).is_err());
    assert!(proves_owner(&header, b"pin4adkoz", Some(&TPM), CHEAP).is_err());
    let without_tpm = volume(Factor::Pin, PIN, &sample_code());
    assert!(proves_owner(&without_tpm, PIN, None, CHEAP).is_ok());
}

#[test]
fn the_recovery_code_proves_the_owner() {
    let code = sample_code();
    let header = volume(Factor::TpmPin, PIN, &code);
    assert!(proves_owner(&header, &code_text_shown(&code), Some(&TPM), CHEAP).is_ok());
    assert!(proves_owner(&header, &code_text_shown(&code), None, CHEAP).is_ok());
    assert!(
        proves_owner(
            &header,
            &code_text_shown(&[9; super::CODE]),
            Some(&TPM),
            CHEAP
        )
        .is_err()
    );
}

#[test]
fn a_servers_disk_secret_does_not_prove_the_owner() {
    let secret = code_text_shown(&[0x5a; super::CODE]);
    let code = sample_code();
    let header = volume(Factor::Pin, &secret, &code);
    assert_eq!(
        open_shown(&header, Factor::Pin, &secret, &[], CHEAP),
        Some(KEY)
    );
    assert!(proves_owner(&header, &secret, None, CHEAP).is_err());
    assert!(proves_owner(&header, &secret.to_ascii_uppercase(), None, CHEAP).is_err());
    assert!(proves_owner(&header, &code_text_shown(&code), None, CHEAP).is_ok());
    let with_tpm = volume(Factor::TpmPin, &secret, &code);
    assert!(proves_owner(&with_tpm, &secret, Some(&TPM), CHEAP).is_err());
}

#[test]
fn the_boot_record_is_authenticated_with_the_header() {
    let random = [7; WRAP_RANDOM];
    let code = slot(
        Factor::Recovery,
        &[3; super::CODE],
        &[],
        &random,
        &KEY,
        CHEAP,
    )
    .unwrap();
    let boot = boot_slot(b"\x00\x0bdigest").unwrap();
    let header = encode(&KEY, &[code.clone(), boot]).unwrap();
    assert_eq!(recorded_boot(&header), Some(&b"\x00\x0bdigest"[..]));
    assert_eq!(authentic_boot(&header, &KEY), Some(&b"\x00\x0bdigest"[..]));
    assert_eq!(authentic_boot(&header, &[9; crate::KEY]), None);
    assert_eq!(factors(&header), [Factor::Recovery]);
    assert!(open_shown(&header, Factor::Recovery, &[3; super::CODE], &[], CHEAP).is_some());
    let mut forged = header.clone();
    let at = forged.len() - TAG - 1;
    forged[at] ^= 1;
    assert_ne!(recorded_boot(&forged), recorded_boot(&header));
    assert_eq!(authentic_boot(&forged, &KEY), None);
    let without = encode(&KEY, &[code]).unwrap();
    assert_eq!(authentic_boot(&without, &KEY), None);
    assert!(boot_slot(&[0; MAX_BOOT]).is_some());
    assert_eq!(boot_slot(&[0; MAX_BOOT + 1]), None);
}

#[test]
fn the_release_writer_is_authentic_only_under_the_volume_key() {
    let random = [7; super::WRAP_RANDOM];
    let code = slot(
        Factor::Recovery,
        &[3; super::CODE],
        &[],
        &random,
        &KEY,
        CHEAP,
    )
    .unwrap();
    let boot = boot_slot(b"\x00\x0bdigest").unwrap();
    let writer = writer_slot(b"\x00\x0bwriter").unwrap();
    let writer_key = writer_key_slot(b"blob").unwrap();
    let header = encode(&KEY, &[code.clone(), boot, writer_key, writer]).unwrap();
    assert_eq!(recorded_writer_key(&header), Some(&b"blob"[..]));
    assert_eq!(authentic_writer_key(&header, &KEY), Some(&b"blob"[..]));
    assert_eq!(
        authentic_writer(&header, &KEY),
        Some(&b"\x00\x0bwriter"[..])
    );
    assert_eq!(authentic_boot(&header, &KEY), Some(&b"\x00\x0bdigest"[..]));
    assert_eq!(authentic_writer(&header, &[9; crate::KEY]), None);
    assert_eq!(recorded_writer(&header), Some(&b"\x00\x0bwriter"[..]));
    let mut forged = header.clone();
    let at = forged.len() - TAG - 1;
    forged[at] ^= 1;
    assert_ne!(recorded_writer(&forged), recorded_writer(&header));
    assert_eq!(authentic_writer(&forged, &KEY), None);
    assert_eq!(factors(&header), [Factor::Recovery]);
    let without = encode(&KEY, &[code]).unwrap();
    assert_eq!(authentic_writer(&without, &KEY), None);
    assert_eq!(writer_slot(&[0; MAX_WRITER + 1]), None);
    assert_eq!(recorded_writer_key(&without), None);
    assert_eq!(writer_key_slot(&[0; MAX_WRITER_KEY + 1]), None);
}

#[test]
fn the_mode_record_is_authenticated_and_strict_when_absent() {
    let random = [5; super::WRAP_RANDOM];
    let code = slot(
        Factor::Recovery,
        &[3; super::CODE],
        &[],
        &random,
        &KEY,
        CHEAP,
    )
    .unwrap();
    let without = encode(&KEY, core::slice::from_ref(&code)).unwrap();
    assert_eq!(authentic_mode(&without, &KEY), Some(0));
    let header = encode(&KEY, &[code.clone(), mode_slot(1).unwrap()]).unwrap();
    assert_eq!(authentic_mode(&header, &KEY), Some(1));
    assert_eq!(recorded_mode(&header), Some(1));
    let later = [MODE, VERSION + 1, 1, 0, 1].to_vec();
    let not_understood = [
        std::vec![code.clone(), later],
        std::vec![code.clone(), mode_slot(1).unwrap(), mode_slot(1).unwrap()],
        std::vec![code.clone(), mode_slot(0).unwrap()],
        std::vec![code.clone(), record_slot(MODE, &[1, 1], 2).unwrap()],
    ];
    for slots in not_understood {
        let header = encode(&KEY, &slots).unwrap();
        assert_eq!(authentic_mode(&header, &KEY), None);
    }
    assert_eq!(authentic_mode(&header, &[9; crate::KEY]), None);
    let mut forged = header.clone();
    let at = forged.len() - TAG - 1;
    forged[at] ^= 1;
    assert_eq!(authentic_mode(&forged, &KEY), None);
}

#[test]
fn each_volume_key_gives_its_own_block_seal_key() {
    let seal = |byte| *block_seal_key(&[byte; crate::KEY]).expose();
    assert_eq!(seal(1), seal(1));
    assert_ne!(seal(1), seal(2));
    assert_ne!(seal(1), [0; BLOCK_SEAL_KEY]);
    assert_ne!(seal(1), [1; BLOCK_SEAL_KEY]);
}

/// A cost whose memory no machine has, so the secret is never checked.
const UNAFFORDABLE: Cost = Cost {
    memory_kib: u32::MAX,
    passes: 1,
    lanes: 1,
};

/// A secret that could not be checked for want of memory is told apart
/// from a wrong one, right or wrong, so the caller counts no attempt.
#[test]
#[cfg_attr(
    miri,
    ignore = "Miri stops on an allocation no machine can make, where a real allocator fails it"
)]
fn no_memory_to_check_a_secret_is_not_a_wrong_secret() {
    let header = desktop();
    for typed in [PIN, b"pin4adkoz"] {
        assert_eq!(
            super::open(&header, Factor::TpmPin, typed, &TPM, UNAFFORDABLE).err(),
            Some(Refused::NoMemory)
        );
        assert_eq!(
            proves_owner(&header, typed, Some(&TPM), UNAFFORDABLE),
            Err(Refused::NoMemory)
        );
    }
    assert_eq!(
        proves_owner(&header, b"pin4adkoz", Some(&TPM), CHEAP),
        Err(Refused::Wrong)
    );
}

#[test]
fn each_factor_wraps_the_key_under_its_own_label() {
    let random = [1; WRAP_RANDOM];
    let pin = slot(Factor::Pin, PIN, &[], &random, &KEY, CHEAP).unwrap();
    let recovery = slot(Factor::Recovery, PIN, &[], &random, &KEY, CHEAP).unwrap();
    assert_ne!(pin[SLOT_HEADER..], recovery[SLOT_HEADER..]);
}

#[test]
fn a_slot_of_another_version_is_skipped() {
    let mut code = slot(Factor::Recovery, CODE, &[], &[2; WRAP_RANDOM], &KEY, CHEAP).unwrap();
    code[1] = VERSION.wrapping_add(1);
    let header = encode(&KEY, &[code]).unwrap();
    assert!(factors(&header).is_empty());
}

#[test]
fn the_longest_boot_record_holds_two_sha_512_values() {
    assert!(boot_slot(&[0; 2 + 2 * 64]).is_some());
}

#[test]
fn check_digits_have_known_values() {
    assert_eq!(&code_text_shown(&sample_code())[..9], b"00254a6f6");
    assert_eq!(&code_text_shown(&[0xff; super::CODE])[..9], b"ffffffff8");
}

#[test]
fn a_swap_of_two_neighbouring_digits_is_caught() {
    let text = code_text_shown(&sample_code());
    let mut swapped = text;
    swapped.swap(3, 4);
    assert_eq!(parsed(&swapped), None);
}
