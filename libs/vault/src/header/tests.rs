#![allow(
    clippy::arithmetic_side_effects,
    reason = "sizes and offsets the test sets itself"
)]

extern crate std;

use std::vec;
use std::vec::Vec;

use super::*;

const KEY: Key = [7; 64];
const PARTITION: u64 = FILE_SYSTEM + (4 << 20);

/// The body of a password slot with the TPM, whose wrap no key opens.
pub(super) fn tpm_slot(bit: u8) -> Vec<u8> {
    let terms = [7, 0, 1, 3, 1, 0, 64, 0];
    let sealed = [bit, 0, 3, 0, 1, 32, 0, 0];
    [&terms[..], &[0; 144], &sealed, &[2; 32], &[1; 3]].concat()
}

fn header() -> Header {
    let mut header = Header::new(Suite::AesXts, [9; 32], 4 << 20);
    header.generation = 5;
    header.state = State::Ready;
    header.add_slot(Kind::TpmPassword, tpm_slot(1)).unwrap();
    header.add_slot(Kind::Recovery, vec![0; 152]).unwrap();
    assert!(header.set_record(Kind::SlotAuth, 1, vec![4; 80]));
    header
}

fn stored(header: &Header) -> Vec<u8> {
    header.encode(&KEY).unwrap()
}

/// `bytes` changed by `change`, with the MAC and the checksum made again, as
/// a writer with the volume key could.
fn forged(header: &Header, change: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut bytes = stored(header);
    bytes.truncate(bytes.len() - CHECKSUM - MAC);
    change(&mut bytes);
    let len = u32::try_from(bytes.len() + MAC).unwrap();
    bytes[24..28].copy_from_slice(&len.to_le_bytes());
    let mac = header.mac(&KEY, &bytes);
    bytes.extend_from_slice(&mac);
    let checksum = sha384(&bytes);
    bytes.extend_from_slice(&checksum);
    bytes
}

/// `header` at the next generation.
fn newer(header: &Header) -> Header {
    Header {
        generation: header.generation + 1,
        ..header.clone()
    }
}

fn proved(copies: [&[u8]; 2], key: &Key) -> Option<(usize, Header)> {
    let copies = read(copies, PARTITION).unwrap();
    copies
        .prove(key)
        .map(|proved| (proved.place, proved.header().clone()))
}

fn reread(bytes: &[u8]) -> Header {
    proved([bytes, &[]], &KEY).unwrap().1
}

fn refused(bytes: &[u8]) -> Refused {
    read([bytes, &[]], PARTITION).unwrap_err()
}

#[test]
fn the_bytes_are_where_the_document_says() {
    let bytes = stored(&header());
    assert_eq!(&bytes[..16], b"adkos-crypt5\0\0\0\0");
    assert_eq!(bytes[16..24], 5_u64.to_le_bytes());
    let signed = 128 + (16 + 195) + (16 + 152) + (16 + 80) + 64;
    assert_eq!(bytes[24..28], u32::try_from(signed).unwrap().to_le_bytes());
    assert_eq!(bytes.len(), signed + 48);
    assert_eq!(bytes[28..32], [1, 0, 0, 0]);
    assert_eq!(bytes[32..64], [9; 32]);
    assert_eq!(bytes[64..72], (1_u64 << 20).to_le_bytes());
    assert_eq!(bytes[72..80], (2_u64 << 20).to_le_bytes());
    assert_eq!(bytes[80..88], (4_u64 << 20).to_le_bytes());
    assert_eq!(bytes[88..92], 4096_u32.to_le_bytes());
    assert_eq!(bytes[92..96], 3_u32.to_le_bytes());
    assert_eq!(bytes[96..100], [0; 4]);
    assert_eq!(bytes[100..104], 3_u32.to_le_bytes());
    assert_eq!(bytes[104..128], [0; 24]);
    assert_eq!(
        bytes[128..144],
        [1, 0, 1, 0, 0, 0, 0, 0, 195, 0, 0, 0, 1, 0, 0, 0]
    );
    let info = [&b"adkos-crypt5 header\0\x01\0"[..], &[9; 32]].concat();
    let mac = hmac(&derive(&KEY, &[], &info), &[&bytes[..signed - 64]]);
    assert_eq!(bytes[signed - 64..signed], mac);
    assert_eq!(bytes[signed..], sha384(&bytes[..signed]));
}

#[test]
fn each_kind_has_the_number_the_document_gives_it() {
    for (kind, number) in [
        (Kind::TpmPassword, 1),
        (Kind::Password, 2),
        (Kind::Recovery, 3),
        (Kind::TpmNetwork, 4),
        (Kind::Escrow, 5),
        (Kind::Boot, 6),
        (Kind::Writer, 7),
        (Kind::Mode, 8),
        (Kind::WriterKey, 9),
        (Kind::SlotAuth, 10),
        (Kind::LockoutAuth, 11),
        (Kind::TpmProfile, 12),
        (Kind::ReleaseSeen, 13),
        (Kind::Phrase, 14),
        (Kind::Keyboard, 15),
    ] {
        assert_eq!(kind as u16, number, "{kind:?}");
        assert_eq!(Record::new(kind, 0, vec![]).known(), Some(kind));
    }
}

#[test]
fn a_header_is_read_back_and_proved_only_by_its_key() {
    let header = header();
    let bytes = stored(&header);
    assert_eq!(stored_len(&bytes[..28]), Some(bytes.len()));
    let copies = read([&bytes, &[]], PARTITION).unwrap();
    assert_eq!(copies.claims().state(), State::Ready);
    let claims = copies.claims();
    assert_eq!(claims.records(), &header.records);
    assert_eq!(claims.slots(Kind::TpmPassword)[0].id(), 1);
    assert_eq!(claims.password_slots(7)[0].id(), 1);
    assert_eq!(proved([&bytes, &[]], &KEY), Some((0, header.clone())));
    assert_eq!(proved([&bytes, &[]], &[8; 64]), None);
    assert_eq!(header.record(Kind::SlotAuth, 1), Some(&[4; 80][..]));
    assert_eq!(header.record(Kind::SlotAuth, 2), None);
}

#[test]
fn any_changed_byte_is_not_a_whole_copy() {
    let bytes = stored(&header());
    let step = if cfg!(miri) { 101 } else { 1 };
    for at in (0..bytes.len()).step_by(step) {
        let mut changed = bytes.clone();
        changed[at] ^= 0x80;
        assert_eq!(refused(&changed), Refused::NoHeader, "byte {at}");
    }
    for len in (0..bytes.len()).step_by(step) {
        assert_eq!(refused(&bytes[..len]), Refused::NoHeader, "length {len}");
    }
}

#[test]
fn the_newest_whole_copy_is_used_and_the_first_on_a_tie() {
    let old = header();
    let new = newer(&old);
    let (old_bytes, new_bytes) = (stored(&old), stored(&new));
    for (copies, place) in [
        ([&old_bytes[..], &new_bytes[..]], 1),
        ([&new_bytes[..], &old_bytes[..]], 0),
        ([&new_bytes[..], &new_bytes[..]], 0),
        ([&[][..], &new_bytes[..]], 1),
    ] {
        assert_eq!(proved(copies, &KEY), Some((place, new.clone())));
    }
}

#[test]
fn a_replacement_goes_over_the_other_copy_at_the_next_generation() {
    let old = header();
    let mut changed = old.clone();
    changed.generation = 0;
    assert!(changed.remove_slot(1));
    let mut reused = changed.clone();
    reused.next_slot -= 1;
    let bytes = stored(&old);
    for (disk, target) in [([&bytes[..], &bytes[..]], 1), ([&[][..], &bytes[..]], 0)] {
        let copies = read(disk, PARTITION).unwrap();
        let genuine = copies.prove(&KEY).unwrap();
        assert_eq!(genuine.replace(&reused, &KEY), None);
        let (place, written) = genuine.replace(&changed, &KEY).unwrap();
        assert_eq!(place, target);
        let mut after = disk;
        after[place] = &written;
        let (found, header) = proved(after, &KEY).unwrap();
        assert_eq!((found, header.generation()), (target, 6));
        assert_eq!(header.records, changed.records);
    }
    let last = stored(&Header {
        generation: u64::MAX,
        ..old
    });
    let copies = read([&last, &[]], PARTITION).unwrap();
    assert_eq!(copies.prove(&KEY).unwrap().replace(&changed, &KEY), None);
}

#[test]
fn a_repair_leaves_the_genuine_header_in_both_copies() {
    let old = stored(&header());
    let new = stored(&newer(&header()));
    let forged = newer(&newer(&header())).encode(&[8; 64]).unwrap();
    let other_suite = self::forged(&header(), |bytes| bytes[28] = 2);
    for (disk, target) in [
        ([&new[..], &old[..]], 1),
        ([&old[..], &new[..]], 0),
        ([&new[..], &[][..]], 1),
        ([&forged[..], &new[..]], 0),
        ([&new[..], &other_suite[..]], 1),
    ] {
        let copies = read(disk, PARTITION).unwrap();
        let repair = copies.prove(&KEY).unwrap().repair();
        assert_eq!(repair, Some((target, &new[..])));
    }
    let copies = read([&new, &new], PARTITION).unwrap();
    assert_eq!(copies.prove(&KEY).unwrap().repair(), None);
}

#[test]
fn headers_say_the_same_at_any_generation_and_nothing_else() {
    let old = header();
    let bytes = stored(&newer(&old));
    let copies = read([&bytes, &[]], PARTITION).unwrap();
    assert_eq!(copies.claims().generation(), old.generation() + 1);
    let next = copies.prove(&KEY).unwrap().header().clone();
    assert_ne!(next, old);
    assert!(next.says_the_same(&old) && old.says_the_same(&next));
    let mut changed = next.clone();
    assert!(changed.remove_slot(1));
    assert!(!changed.says_the_same(&next) && !next.says_the_same(&changed));
}

#[test]
fn a_first_header_is_at_generation_one() {
    let first = header().encode_first(&KEY).unwrap();
    let expected = Header {
        generation: 1,
        ..header()
    };
    assert_eq!(reread(&first), expected);
}

#[test]
fn every_value_is_kept() {
    let new = Header::new(Suite::AesXts, [1; 32], 4096);
    assert_eq!((new.generation, new.next_slot), (1, 1));
    assert_eq!(new.state, State::BeingMade);
    let new = Header {
        key_generation: 6,
        ..new
    };
    assert_eq!(reread(&stored(&new)), new);
}

#[test]
fn a_forged_newer_copy_gives_way_to_the_genuine_one() {
    let genuine = header();
    let mut forged = newer(&genuine);
    forged.state = State::BeingMade;
    let forged = forged.encode(&[8; 64]).unwrap();
    let bytes = stored(&genuine);
    let copies = read([&forged, &bytes], PARTITION).unwrap();
    assert_eq!(copies.claims().state(), State::BeingMade);
    assert_eq!(proved([&forged, &bytes], &KEY), Some((1, genuine)));
}

#[test]
fn an_older_copy_never_replaces_a_newer_one_this_release_refuses() {
    let old = header();
    let unsupported = forged(&newer(&old), |bytes| bytes[28] = 2);
    let bytes = stored(&old);
    assert_eq!(
        read([&bytes, &unsupported], PARTITION).unwrap_err(),
        Refused::Unsupported
    );
    let first = stored(&newer(&old));
    let copies = read([&first, &unsupported], PARTITION);
    assert_eq!(copies.unwrap().other, None);
}

#[test]
fn a_value_against_the_format_is_refused() {
    let bytes = stored(&header());
    let refused_at = |at: usize, value| {
        let mut changed = bytes.clone();
        changed[at] = value;
        let hashed = changed.len() - CHECKSUM;
        let checksum = sha384(&changed[..hashed]);
        changed[hashed..].copy_from_slice(&checksum);
        refused(&changed)
    };
    for (at, value) in [
        (30, 2),
        (31, 1),
        (64, 1),
        (66, 0),
        (72, 1),
        (80, 1),
        (88, 1),
        (92, 2),
        (92, 4),
        (100, 2),
        (100, 0),
        (30, 255),
        (104, 1),
        (127, 1),
        (132, 2),
        (134, 1),
        (135, 1),
        (136, 196),
        (140, 0),
        (140, 2),
    ] {
        assert_eq!(
            refused_at(at, value),
            Refused::Invalid,
            "byte {at} at {value}"
        );
    }
    assert_eq!(refused_at(28, 0), Refused::Unsupported);
}

#[test]
fn a_file_system_past_the_partition_is_refused() {
    let bytes = stored(&header());
    assert!(read([&bytes, &[]], PARTITION).is_ok());
    assert_eq!(
        read([&bytes, &[]], PARTITION - 1).unwrap_err(),
        Refused::Invalid
    );
    for len in [0, 1, 4095, u64::MAX, u64::MAX - 4095] {
        let changed = forged(&header(), |bytes| {
            bytes[80..88].copy_from_slice(&len.to_le_bytes());
        });
        let copies = read([&changed, &[]], u64::MAX);
        assert_eq!(copies.unwrap_err(), Refused::Invalid, "{len}");
    }
}

#[test]
fn an_unknown_record_is_kept_unless_it_is_required() {
    let mut header = header();
    let unknown = Record {
        kind: 900,
        version: 1,
        flags: 6,
        group: 2,
        threshold: 3,
        id: 2,
        body: vec![5; 3],
    };
    let newer = Record {
        kind: 1,
        version: 2,
        ..unknown.clone()
    };
    header.records.extend([unknown.clone(), newer]);
    let bytes = stored(&header);
    assert_eq!(reread(&bytes), header);
    let required = forged(&header, |bytes| {
        let last = bytes.len() - 19;
        bytes[last + 4] = 7;
    });
    assert_eq!(refused(&required), Refused::Unsupported);
    assert!(header.remove_slot(2));
    assert_eq!(header.records.len(), 4);
    header.records.push(Record {
        flags: 1,
        ..unknown
    });
    assert_eq!(header.encode(&KEY), None);
}

#[test]
fn the_auth_value_of_a_slot_of_a_newer_release_is_accepted() {
    let mut header = header();
    let id = header.add_slot(Kind::TpmPassword, vec![1]).unwrap();
    header.records.last_mut().unwrap().version = 2;
    assert!(header.set_record(Kind::SlotAuth, id, vec![2; 80]));
    assert_eq!(reread(&stored(&header)), header);
    let before = header.clone();
    assert!(!header.remove_slot(id));
    assert_eq!(header, before);
}

#[test]
fn a_record_of_a_newer_release_is_neither_read_nor_changed() {
    let mut header = header();
    assert!(header.set_record(Kind::Mode, 0, vec![1]));
    header.records.last_mut().unwrap().version = 2;
    let kept = header.records.clone();
    assert_eq!(header.record(Kind::Mode, 0), None);
    assert!(header.set_record(Kind::Mode, 0, vec![2]));
    assert_eq!(header.records[..kept.len()], kept);
    assert_eq!(header.record(Kind::Mode, 0), Some(&[2][..]));
    assert_eq!(reread(&stored(&header)), header);
}

#[test]
fn a_required_record_stays_required_when_it_changes() {
    let mut header = header();
    header.records[0].flags = 1;
    header.records[2].flags = 1;
    assert!(header.set_record(Kind::SlotAuth, 1, vec![9; 80]));
    assert_eq!(header.records[2].flags, 1);
    assert_eq!(header.record(Kind::SlotAuth, 1), Some(&[9; 80][..]));
    assert_eq!(reread(&stored(&header)), header);
}

#[test]
fn slot_ids_are_never_used_twice() {
    let mut header = header();
    assert!(header.remove_slot(1));
    assert!(!header.remove_slot(1));
    assert_eq!(header.record(Kind::SlotAuth, 1), None);
    assert_eq!(header.add_slot(Kind::TpmPassword, tpm_slot(1)), Some(3));
    assert_eq!(header.add_slot(Kind::Boot, vec![]), None);
    assert_eq!(header.next_slot, 4);
    assert_eq!(reread(&stored(&header)), header);
    header.next_slot = u32::MAX;
    assert_eq!(header.add_slot(Kind::Recovery, vec![]), None);
}

#[test]
fn a_slot_has_an_id_of_its_own_below_the_next_one() {
    let with = |ids: &[u32], next_slot| {
        let mut header = Header::new(Suite::AesXts, [1; 32], 4096);
        for id in ids {
            header.add_slot(Kind::Recovery, vec![0; 152]).unwrap();
            header.records.last_mut().unwrap().id = *id;
        }
        header.next_slot = next_slot;
        header.encode(&KEY).is_some()
    };
    assert!(with(&[], 1));
    assert!(with(&[2, 1], 3));
    assert!(!with(&[], 0));
    assert!(!with(&[0], 1));
    assert!(!with(&[1, 1], 2));
    assert!(!with(&[1, 3, 1], 4));
    assert!(!with(&[2], 2));
    let mut unknown = Header::new(Suite::AesXts, [1; 32], 4096);
    unknown.add_slot(Kind::Recovery, vec![0; 152]).unwrap();
    unknown.records[0].kind = 900;
    assert!(unknown.encode(&KEY).is_some());
    unknown.records[0].id = 2;
    assert!(unknown.encode(&KEY).is_none());
}

#[test]
fn a_record_belongs_to_a_slot_or_to_the_volume() {
    let with = |kind: Kind, id| {
        let mut header = header();
        header.set_record(kind, id, vec![1; 80]).then_some(header)
    };
    assert!(with(Kind::SlotAuth, 1).unwrap().encode(&KEY).is_some());
    assert!(with(Kind::SlotAuth, 2).unwrap().encode(&KEY).is_none());
    assert!(with(Kind::SlotAuth, 3).unwrap().encode(&KEY).is_none());
    assert!(with(Kind::SlotAuth, 0).unwrap().encode(&KEY).is_none());
    let mut without_slot = header();
    assert!(without_slot.remove_slot(1));
    assert!(without_slot.set_record(Kind::SlotAuth, 1, vec![1; 80]));
    assert_eq!(without_slot.encode(&KEY), None);
    let mut about_nothing = with(Kind::SlotAuth, 0).unwrap();
    about_nothing.records[1].kind = 900;
    about_nothing.records[1].id = 0;
    assert_eq!(about_nothing.encode(&KEY), None);
    assert!(with(Kind::LockoutAuth, 0).unwrap().encode(&KEY).is_some());
    assert!(with(Kind::LockoutAuth, 1).unwrap().encode(&KEY).is_none());
    assert_eq!(with(Kind::Escrow, 0), None);
    let mut both = header();
    assert!(both.set_record(Kind::SlotAuth, 2, vec![6; 80]));
    assert_eq!(both.record(Kind::SlotAuth, 1), Some(&[4; 80][..]));
    let mut repeated = with(Kind::Mode, 0).unwrap();
    assert!(repeated.set_record(Kind::Mode, 0, vec![2]));
    assert_eq!(repeated.record(Kind::Mode, 0), Some(&[2][..]));
    assert!(repeated.encode(&KEY).is_some());
    let record = repeated.records.last().unwrap().clone();
    repeated.records.push(record);
    assert_eq!(repeated.encode(&KEY), None);
}

#[test]
fn the_release_seen_is_kept_as_the_document_says() {
    let seen = ReleaseSeen {
        key_list: 1,
        floor: 2,
        index_key_list: 3,
        index_floor: 4,
        failed_raises: 5,
    };
    let mut header = header();
    assert_eq!(header.release_seen(), None);
    let mut body = vec![0; 40];
    for (at, value) in [(0, 1), (8, 2), (16, 3), (24, 4), (32, 5)] {
        body[at] = value;
    }
    assert_eq!(seen.encode(), body);
    assert!(header.set_record(Kind::ReleaseSeen, 0, body.clone()));
    assert_eq!(header.release_seen(), Some(seen));
    assert_eq!(reread(&stored(&header)), header);
    body[36] = 1;
    for refused in [body, vec![0; 41], vec![0; 39]] {
        assert!(header.set_record(Kind::ReleaseSeen, 0, refused));
        assert_eq!(header.encode(&KEY), None);
    }
}

#[test]
fn the_keyboard_is_kept_as_the_document_says() {
    let mut header = header();
    assert_eq!(header.keyboard(), 0);
    assert!(!header.set_keyboard(0));
    assert_eq!(header.record(Kind::Keyboard, 0), None);
    for (number, changes) in [(0x0102, true), (0x0102, false), (0, false), (2, true)] {
        assert_eq!(header.set_keyboard(number), changes, "{number}");
        let read = reread(&stored(&header));
        assert_eq!(read, header);
        assert_eq!(read.keyboard(), if number == 2 { 2 } else { 0x0102 });
    }
    assert_eq!(header.record(Kind::Keyboard, 0), Some(&[2, 0][..]));
    let bytes = stored(&header);
    let copies = read([&bytes, &[]], PARTITION).unwrap();
    assert_eq!(copies.claims().keyboard(), 2);
    let record = header.records.last().unwrap();
    assert_eq!((record.kind, record.flags, record.id), (15, 0, 0));
    for len in [0, 1, 3] {
        assert!(header.set_record(Kind::Keyboard, 0, vec![0; len]));
        assert_eq!(header.encode(&KEY), None, "{len}");
    }
}

#[test]
fn a_slot_or_kept_value_of_another_shape_is_refused() {
    for (at, value) in [(0, 0), (1, 1), (2, 0), (4, 3), (5, 1), (7, 1)] {
        let mut header = Header::new(Suite::AesXts, [1; 32], 4096);
        let mut body = tpm_slot(1);
        assert_ne!(body[152 + at], value);
        body[152 + at] = value;
        header.add_slot(Kind::TpmPassword, body).unwrap();
        assert_eq!(header.encode(&KEY).is_some(), at == 0, "byte {at}");
    }
    for (kind, len, accepted) in [
        (Kind::TpmPassword, 152, false),
        (Kind::Recovery, 151, false),
        (Kind::Recovery, 152, true),
        (Kind::Recovery, 153, false),
        (Kind::Phrase, 152, true),
        (Kind::Escrow, 152, false),
        (Kind::Escrow, 1335, false),
        (Kind::Escrow, 1336, true),
        (Kind::Escrow, 1337, false),
    ] {
        let mut header = Header::new(Suite::AesXts, [1; 32], 4096);
        header.add_slot(kind, vec![0; len]).unwrap();
        assert_eq!(header.encode(&KEY).is_some(), accepted, "{kind:?} {len}");
    }
    for (kind, len) in [(Kind::SlotAuth, 79), (Kind::LockoutAuth, 81)] {
        let mut header = header();
        let id = u32::from(kind == Kind::SlotAuth);
        assert!(header.set_record(kind, id, vec![0; len]));
        assert_eq!(header.encode(&KEY), None);
    }
}

#[test]
fn a_network_slot_has_a_recipient_and_a_sealed_object() {
    let sealed = &tpm_slot(5)[152..];
    let body = [&vec![0; 1336][..], sealed].concat();
    let mut header = header();
    header.add_slot(Kind::TpmNetwork, body.clone()).unwrap();
    assert_eq!(reread(&stored(&header)), header);
    assert_eq!(header.slots(Kind::TpmNetwork)[0].sealed().unwrap().bit, 5);
    header.records.last_mut().unwrap().body[0] = 1;
    assert_eq!(header.encode(&KEY), None);
}

#[test]
fn two_slots_never_share_a_revocation_bit() {
    let with = |bit| {
        let mut header = header();
        header.add_slot(Kind::TpmPassword, tpm_slot(9)).unwrap();
        header.add_slot(Kind::TpmPassword, tpm_slot(bit)).unwrap();
        header.encode(&KEY).is_some()
    };
    assert!(with(0));
    assert!(with(63));
    for bit in [1, 9, 64, 255] {
        assert!(!with(bit), "{bit}");
    }
}

#[test]
fn the_tpm_profile_is_kept_as_the_document_says() {
    let profile = TpmProfile {
        bank: 11,
        aes: 256,
        pcrs: 0x3010,
        revocation_index: 0x0180_ad02,
        revocation_number: 5,
        revoked: 6,
        primary: vec![7; 34],
    };
    let mut body = vec![11, 0, 0, 1, 0x10, 0x30, 0, 0, 2, 0xad, 0x80, 1, 5, 0, 0, 0];
    body.extend([6, 0, 0, 0, 0, 0, 0, 0, 34, 0]);
    body.extend([7; 34]);
    assert_eq!(profile.encode().unwrap(), body);
    let mut header = header();
    assert_eq!(header.tpm_profile(), None);
    assert!(header.set_record(Kind::TpmProfile, 0, body.clone()));
    assert_eq!(header.tpm_profile(), Some(profile.clone()));
    let bytes = stored(&header);
    let copies = read([&bytes, &[]], PARTITION).unwrap();
    assert_eq!(copies.claims().tpm_profile(), Some(profile.clone()));
    assert_eq!(reread(&bytes), header);
    let unnamed = [&body[..24], &[0, 0]].concat();
    for refused in [&body[..59], &body[..25], &[], &unnamed] {
        assert!(header.set_record(Kind::TpmProfile, 0, refused.to_vec()));
        assert_eq!(header.encode(&KEY), None);
    }
    for primary in [vec![], vec![7; 65_536]] {
        let refused = TpmProfile {
            primary,
            ..profile.clone()
        };
        assert_eq!(refused.encode(), None);
    }
}

#[test]
fn a_revoked_bit_is_never_given_again() {
    let mut header = header();
    assert_eq!((header.free_bit(), header.revoke_slot(1)), (None, None));
    let with = |revoked| {
        let profile = TpmProfile {
            bank: 11,
            aes: 128,
            pcrs: 0,
            revocation_index: 0,
            revocation_number: 1,
            revoked,
            primary: vec![1],
        };
        profile.encode().unwrap()
    };
    assert!(header.set_record(Kind::TpmProfile, 0, with(0b101)));
    assert_eq!(header.free_bit(), Some(3));
    assert!(header.set_record(Kind::TpmProfile, 0, with(0b111)));
    assert_eq!(header.free_bit(), Some(3));
    assert!(header.set_record(Kind::TpmProfile, 0, with(0b101)));
    let before = header.clone();
    assert_eq!((header.revoke_slot(2), header.revoke_slot(9)), (None, None));
    assert_eq!(header, before);
    assert_eq!(header.revoke_slot(1), Some(()));
    assert_eq!(header.tpm_profile().unwrap().revoked, 0b111);
    assert_eq!(header.record(Kind::SlotAuth, 1), None);
    assert_eq!((header.free_bit(), header.revoke_slot(1)), (Some(3), None));
    assert_eq!(reread(&stored(&header)), header);
    assert!(header.set_record(Kind::TpmProfile, 0, with(u64::MAX >> 1)));
    assert_eq!(header.free_bit(), Some(63));
    assert!(header.set_record(Kind::TpmProfile, 0, with(u64::MAX)));
    assert_eq!(header.free_bit(), None);
}

#[test]
fn each_volume_key_gives_its_own_keys_for_each_use() {
    let header = |volume| Header::new(Suite::AesXts, [volume; 32], 4096);
    let auth = |volume| *header(volume).secure_boot_auth(&KEY).expose();
    let staging = |volume| *header(volume).staging_key(&KEY).expose();
    assert_ne!(auth(1), auth(2));
    assert_ne!(staging(1), staging(2));
    assert_ne!(auth(1)[..], staging(1)[..32]);
    let info = [&b"adkos-crypt5 secure boot\0\x01\0"[..], &[1; 32]].concat();
    assert_eq!(auth(1)[..], derive(&KEY, &[], &info)[..32]);
    let info = [&b"adkos-crypt5 staging\0\x01\0"[..], &[1; 32]].concat();
    assert_eq!(staging(1), derive(&KEY, &[], &info));
}

#[test]
fn each_key_of_the_file_system_is_of_its_label_suite_and_volume() {
    let header = Header::new(Suite::AesXts, [1; 32], 3 * 4096);
    let (keys, identity) = header.file_system(&KEY);
    let described = (identity.suite, identity.volume, identity.available);
    assert_eq!(described, (1, [1; 32], 3));
    let expected = |label: &[u8]| derive(&KEY, &[], &[label, &b"\0\x01\0"[..], &[1; 32]].concat());
    let (mut block, mut same) = ([5; 4096], [5; 4096]);
    keys.data.encrypt(9, &mut block);
    Xts::new(&expected(b"adkos-crypt5 data")).encrypt(9, &mut same);
    assert_eq!(block, same);
    for (made, label) in [
        (&keys.tag, &b"adkos-crypt5 tag"[..]),
        (&keys.superblock, b"adkos-crypt5 super"),
        (&keys.digest, b"adkos-crypt5 digest"),
        (&keys.log, b"adkos-crypt5 log"),
    ] {
        assert_eq!(made.expose()[..], expected(label)[..32]);
    }
}

#[test]
fn each_volume_and_number_has_a_revocation_index_of_its_own() {
    let reference = |volume, number| {
        Header::new(Suite::AesXts, [volume; 32], 4096).revocation_reference(number)
    };
    let made_apart = [
        0x75, 0x91, 0xbe, 0xa8, 0xa5, 0x28, 0xc8, 0x52, 0x38, 0x1f, 0xeb, 0xab, 0x68, 0x03, 0x46,
        0x10, 0x1c, 0x4a, 0x72, 0x24, 0xea, 0xa9, 0xf1, 0x68, 0x53, 0xf9, 0xa9, 0x10, 0x90, 0x70,
        0x90, 0xe1,
    ];
    assert_eq!(reference(9, 0x0102_0304), made_apart);
    assert_ne!(reference(9, 0x0102_0305), made_apart);
    assert_ne!(reference(8, 0x0102_0304), made_apart);
}

#[test]
fn only_a_finished_header_is_ready() {
    let mut making = header();
    making.state = State::BeingMade;
    let first = stored(&making);
    let ready = |bytes: &[u8], key| {
        let copies = read([bytes, &[]], PARTITION).unwrap();
        copies.prove_ready(key).map(|proved| proved.header().state)
    };
    assert_eq!(ready(&first, &KEY), None);
    let finished = header().finish(&first, PARTITION, &KEY).unwrap();
    assert_eq!(ready(&finished, &KEY), Some(State::Ready));
    assert_eq!(ready(&finished, &[8; 64]), None);
    assert_eq!(reread(&finished).generation, making.generation + 1);
    assert_eq!(header().finish(&first, PARTITION, &[8; 64]), None);
}

#[test]
fn a_record_is_removed_alone_and_a_claim_reads_only_the_volumes_own() {
    let mut header = header();
    let mode = Record {
        kind: Kind::Mode as u16,
        version: 1,
        flags: 0,
        group: 0,
        threshold: 0,
        id: 0,
        body: vec![2],
    };
    let newer = Record {
        version: 2,
        ..mode.clone()
    };
    assert!(header.set_record(Kind::Mode, 0, vec![2]));
    assert!(header.set_record(Kind::Writer, 0, vec![5; 34]));
    header.records.push(newer.clone());
    let bytes = stored(&header);
    let copies = read([&bytes, &[]], PARTITION).unwrap();
    assert_eq!(copies.claims().record(Kind::Mode), Some(&[2][..]));
    assert_eq!(copies.claims().record(Kind::Writer), Some(&[5; 34][..]));
    assert_eq!(copies.claims().record(Kind::SlotAuth), None);
    header.remove_record(Kind::Mode);
    assert_eq!(header.record(Kind::Mode, 0), None);
    assert!(header.records.contains(&newer));
    assert_eq!(header.record(Kind::Writer, 0), Some(&[5; 34][..]));
    let before = header.clone();
    header.remove_record(Kind::SlotAuth);
    header.remove_record(Kind::TpmPassword);
    header.remove_record(Kind::Boot);
    assert_eq!(header, before);
}
