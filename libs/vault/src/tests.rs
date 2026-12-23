use super::*;

/// The functions under test, with their secrets shown so tests can compare them.
fn unlock_shown(
    name: &str,
    password: &[u8],
    machine: &[u8],
    record: &[u8],
    cost: Cost,
) -> Option<Key> {
    super::unlock(name, password, machine, record, cost)
        .ok()
        .map(|key| *key.expose())
}

fn class_key_shown(user: &Key, class: u8) -> Key {
    *super::class_key(user, class).expose()
}

fn recovery_code_shown(random: &[u8; RECOVERY]) -> [u8; RECOVERY * 2 + RECOVERY / 2 - 1] {
    *super::recovery_code(random).expose()
}

/// The smallest memory Argon2id takes under Miri, which runs it far slower.
const CHEAP: Cost = Cost {
    memory_kib: if cfg!(miri) { 8 } else { 64 },
    passes: 1,
    lanes: 1,
};
const MACHINE: [u8; 32] = [3; 32];

fn random<const N: usize>(seed: u8) -> [u8; N] {
    core::array::from_fn(|at| seed.wrapping_add(u8::try_from(at % 256).unwrap_or(0)))
}

#[test]
fn the_user_key_needs_the_password_the_machine_secret_and_the_name() {
    let key = random::<KEY>(40);
    let record = wrap("ana", b"secret", &MACHINE, &random(1), &key, CHEAP).unwrap();
    let changed = wrap("ana", b"new one", &MACHINE, &random(2), &key, CHEAP).unwrap();
    assert_eq!(
        unlock_shown("ana", b"new one", &MACHINE, &changed, CHEAP),
        Some(key)
    );
    assert_eq!(
        unlock_shown("ana", b"secret", &MACHINE, &changed, CHEAP),
        None
    );
    assert_eq!(
        unlock_shown("ana", b"secret", &MACHINE, &record, CHEAP),
        Some(key)
    );
    assert_eq!(
        unlock_shown("ana", b"secreT", &MACHINE, &record, CHEAP),
        None
    );
    assert_eq!(
        unlock_shown("ana", b"secret", &[4; 32], &record, CHEAP),
        None
    );
    assert_eq!(
        unlock_shown("bob", b"secret", &MACHINE, &record, CHEAP),
        None
    );
    assert_eq!(
        unlock_shown("ana", b"secret", &MACHINE, &record[1..], CHEAP),
        None
    );
    let mut tampered = record;
    tampered[SALT + NONCE] ^= 1;
    assert_eq!(
        unlock_shown("ana", b"secret", &MACHINE, &tampered, CHEAP),
        None
    );
    assert!(
        !record
            .windows(8)
            .any(|window| key.windows(8).any(|part| part == window))
    );
}

#[test]
fn files_have_their_own_key_and_detect_tampering_or_renaming() {
    let user = random::<KEY>(9);
    let sealed = seal_file(&user, "notes", &random(5), b"hello world");
    assert_eq!(sealed.len(), OVERHEAD + 11);
    assert!(!sealed.windows(5).any(|window| window == b"hello"));
    assert_eq!(open_file(&user, "notes", &sealed).unwrap(), b"hello world");
    assert_eq!(open_file(&user, "other", &sealed), None);
    assert_eq!(open_file(&random(10), "notes", &sealed), None);
    let mut tampered = sealed.clone();
    *tampered.last_mut().unwrap() ^= 1;
    assert_eq!(open_file(&user, "notes", &tampered), None);
    assert_eq!(open_file(&user, "notes", &sealed[..OVERHEAD - 1]), None);
    let empty = seal_file(&user, "empty", &random(6), b"");
    assert_eq!(open_file(&user, "empty", &empty).unwrap(), b"");
    assert_ne!(
        seal_file(&user, "notes", &random(7), b"hello world"),
        sealed
    );
}

#[test]
fn classes_have_their_own_keys_and_recovery_codes_are_grouped_hex() {
    let user = random::<KEY>(9);
    let (unlocked, kept) = (
        class_key_shown(&user, UNLOCKED),
        class_key_shown(&user, AFTER_FIRST_UNLOCK),
    );
    assert_ne!(unlocked, kept);
    assert_ne!(unlocked, user);
    let sealed = seal_file(&kept, "notes", &random(5), b"sync token");
    assert_eq!(open_file(&unlocked, "notes", &sealed), None);
    assert_eq!(
        open_file(&kept, "notes", &sealed).as_deref(),
        Some(&b"sync token"[..])
    );
    let code = recovery_code_shown(&[0xab; RECOVERY]);
    assert_eq!(&code[..10], b"abab-abab-");
    assert_eq!(code.len(), 49);
    assert!(
        code.split(|&byte| byte == b'-')
            .all(|group| group.len() == 4)
    );
}

#[test]
fn a_sealed_file_holds_its_parts_in_order_and_grows_by_the_overhead() {
    let parts: [u8; FILE_RANDOM] = random(60);
    let sealed = seal_file(&random::<KEY>(40), "notes", &parts, b"some text");
    assert_eq!(sealed.len(), b"some text".len() + OVERHEAD);
    assert_eq!(&sealed[..NONCE], &parts[..NONCE]);
    assert_eq!(&sealed[NONCE + KEY + TAG..][..NONCE], &parts[NONCE + KEY..]);
}
