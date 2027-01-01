use core::cell::RefCell;

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use adkos_bytes::le;

use super::*;
use crate::KEY;

/// [`super::check`], with the key shown so tests can compare it.
fn check_shown(
    store: &impl Store,
    waits: &mut Attempts,
    clock: impl Fn() -> u64,
    attempt: Attempt<'_>,
    cost: Cost,
) -> Result<Key, Failure> {
    super::check(store, waits, clock, attempt, cost).map(|key| *key.expose())
}

const CHEAP: Cost = Cost {
    memory_kib: if cfg!(miri) { 8 } else { 64 },
    passes: 1,
    lanes: 1,
};
const MACHINE: [u8; 32] = [3; 32];
const KEY_BYTES: Key = [7; KEY];
const RANDOM: [u8; WRAP_RANDOM] = [9; WRAP_RANDOM];

/// Files in memory; `refuse` makes every write fail, as a full or failing disk.
#[derive(Default)]
struct Memory {
    files: RefCell<BTreeMap<String, Vec<u8>>>,
    refuse: bool,
}

impl Store for Memory {
    fn read(&self, path: &str) -> Result<Vec<u8>, Failure> {
        self.files.borrow().get(path).cloned().ok_or(NOT_FOUND)
    }

    fn write(&self, path: &str, data: &[u8]) -> Result<(), Failure> {
        if self.refuse {
            return Err("storage full");
        }
        self.files
            .borrow_mut()
            .insert(String::from(path), Vec::from(data));
        Ok(())
    }
}

impl Memory {
    fn failures(&self) -> Option<u32> {
        let bytes = self.read(&path("ana", "failures")).ok()?;
        Some(le::u32(bytes.try_into().ok()?))
    }
}

/// Account `ana` with password `right`, bound to [`MACHINE`], and a
/// recovery code `code`.
fn account() -> Memory {
    let store = Memory::default();
    store
        .write(&path("ana", "machine"), &machine_tag(&MACHINE))
        .unwrap();
    let wrap = |attempt| rewrap(&store, attempt, &KEY_BYTES, &RANDOM, CHEAP).unwrap();
    wrap(attempt(b"right", Record::Key));
    wrap(Attempt {
        machine: &[],
        ..attempt(b"code", Record::Recovery)
    });
    store
}

fn attempt(password: &[u8], record: Record) -> Attempt<'_> {
    Attempt {
        name: "ana",
        record,
        password,
        machine: &MACHINE,
    }
}

/// A clock that stays at `now`.
const fn at(now: u64) -> impl Fn() -> u64 {
    move || now
}

#[test]
fn the_right_password_opens_and_clears_the_count() {
    let store = account();
    let mut waits = Attempts::new(0);
    assert_eq!(
        check_shown(
            &store,
            &mut waits,
            at(0),
            attempt(b"wrong", Record::Key),
            CHEAP
        ),
        Err(WRONG)
    );
    assert_eq!(store.failures(), Some(1));
    assert_eq!(
        check_shown(
            &store,
            &mut waits,
            at(0),
            attempt(b"right", Record::Key),
            CHEAP
        ),
        Ok(KEY_BYTES)
    );
    assert_eq!(store.failures(), Some(0));
}

/// The fault of L001: an attempt the disk cannot count is never tried, so
/// a guesser cannot get free tries by filling the disk or cutting the
/// service off before the count is written.
#[test]
fn an_attempt_that_cannot_be_counted_is_not_tried() {
    let mut store = account();
    store.refuse = true;
    let mut waits = Attempts::new(0);
    assert_eq!(
        check_shown(
            &store,
            &mut waits,
            at(0),
            attempt(b"right", Record::Key),
            CHEAP
        ),
        Err(WAIT)
    );
    assert_eq!(store.failures(), None);
}

#[test]
fn a_wrong_attempt_stays_counted_whatever_happens_next() {
    let store = account();
    let mut waits = Attempts::new(0);
    for expected in 1..=2 {
        assert_eq!(
            check_shown(
                &store,
                &mut waits,
                at(0),
                attempt(b"wrong", Record::Key),
                CHEAP
            ),
            Err(WRONG)
        );
        assert_eq!(store.failures(), Some(expected));
    }
}

#[test]
fn after_the_free_tries_every_attempt_waits_its_delay() {
    let store = account();
    let mut waits = Attempts::new(0);
    for _ in 0..attempts::FREE {
        assert_eq!(
            check_shown(
                &store,
                &mut waits,
                at(0),
                attempt(b"wrong", Record::Key),
                CHEAP
            ),
            Err(WRONG)
        );
    }
    let delay = attempts::delay(attempts::FREE);
    let early = check_shown(
        &store,
        &mut waits,
        at(delay - 1),
        attempt(b"right", Record::Key),
        CHEAP,
    );
    assert_eq!(early, Err(WAIT));
    assert_eq!(store.failures(), Some(attempts::FREE));
    let on_time = check_shown(
        &store,
        &mut waits,
        at(delay),
        attempt(b"right", Record::Key),
        CHEAP,
    );
    assert_eq!(on_time, Ok(KEY_BYTES));
}

/// The class of FR-10: a service started again knows the count from disk
/// and not when the last failure was, so it waits as if it had just failed.
#[test]
fn a_restarted_service_still_makes_the_next_attempt_wait() {
    let store = account();
    let mut waits = Attempts::new(0);
    for _ in 0..attempts::FREE {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "only the wrong attempt it counts matters here"
        )]
        let _ = check_shown(
            &store,
            &mut waits,
            at(0),
            attempt(b"wrong", Record::Key),
            CHEAP,
        );
    }
    let restart = 50_000;
    let mut restarted = Attempts::new(restart);
    let check_at = |waits: &mut Attempts, now| {
        check_shown(
            &store,
            waits,
            at(now),
            attempt(b"right", Record::Key),
            CHEAP,
        )
    };
    assert_eq!(check_at(&mut restarted, restart), Err(WAIT));
    let later = restart + attempts::delay(attempts::FREE);
    assert_eq!(check_at(&mut restarted, later), Ok(KEY_BYTES));
}

#[test]
fn a_counter_of_the_wrong_size_is_tampering() {
    let store = account();
    store.write(&path("ana", "failures"), &[0; 5]).unwrap();
    let mut waits = Attempts::new(0);
    assert_eq!(
        check_shown(
            &store,
            &mut waits,
            at(0),
            attempt(b"right", Record::Key),
            CHEAP
        ),
        Err(TAMPERED)
    );
}

#[test]
fn another_machine_opens_only_the_recovery_record() {
    let store = account();
    let mut waits = Attempts::new(0);
    let elsewhere = Attempt {
        machine: &[4; 32],
        ..attempt(b"right", Record::Key)
    };
    assert_eq!(
        check_shown(&store, &mut waits, at(0), elsewhere, CHEAP),
        Err(TPM_CHANGED)
    );
    assert_eq!(store.failures(), None);
    let recovery = Attempt {
        machine: &[4; 32],
        ..attempt(b"code", Record::Recovery)
    };
    assert_eq!(
        check_shown(&store, &mut waits, at(0), recovery, CHEAP),
        Ok(KEY_BYTES)
    );
}

#[test]
fn a_record_moved_to_another_name_or_kind_opens_nothing() {
    let store = account();
    let pending = attempt(b"one-use", Record::Pending);
    rewrap(&store, pending, &KEY_BYTES, &RANDOM, CHEAP).unwrap();
    let moved = store.read(&path("ana", "pending")).unwrap();
    assert_eq!(moved.len(), RECORD_SIZE);
    store.write(&path("ana", "key"), &moved).unwrap();
    let mut waits = Attempts::new(0);
    assert_eq!(
        check_shown(
            &store,
            &mut waits,
            at(0),
            attempt(b"one-use", Record::Key),
            CHEAP
        ),
        Err(WRONG)
    );
    let copied = store.read(&path("ana", "recovery")).unwrap();
    store.write(&path("bob", "recovery"), &copied).unwrap();
    let as_bob = Attempt {
        name: "bob",
        ..attempt(b"code", Record::Recovery)
    };
    assert_eq!(
        check_shown(&store, &mut waits, at(0), as_bob, CHEAP),
        Err(WRONG)
    );
}

#[test]
fn a_missing_record_is_not_found_and_not_counted() {
    let store = account();
    let mut waits = Attempts::new(0);
    assert_eq!(
        check_shown(
            &store,
            &mut waits,
            at(0),
            attempt(b"x", Record::Pending),
            CHEAP
        ),
        Err(NOT_FOUND)
    );
    assert_eq!(store.failures(), None);
}

#[test]
fn names_are_short_and_plain() {
    assert!(valid("ana"));
    assert!(valid("a-b_9"));
    assert!(valid(&"a".repeat(32)));
    assert!(!valid(""));
    assert!(!valid(&"a".repeat(33)));
    for bad in ["a/b", "..", "a b", "ñ", "a\0"] {
        assert!(!valid(bad), "{bad}");
    }
}

#[test]
fn the_disk_prompt_waits_after_its_free_tries() {
    let mut disk = DiskAttempts::default();
    for _ in 0..attempts::FREE {
        assert_eq!(disk.attempt(at(10), || Err::<(), _>(WRONG)), Err(WRONG));
    }
    let untried = || -> Result<(), Failure> { panic!("tried while it waits") };
    let end = 10 + attempts::delay(attempts::FREE);
    assert_eq!(disk.attempt(at(10), untried), Err(WAIT));
    assert_eq!(disk.attempt(at(end - 1), untried), Err(WAIT));
    assert_eq!(disk.attempt(at(end), || Ok(7)), Ok(7));
    assert_eq!(disk, DiskAttempts::default());
}

/// Neither a right nor a wrong secret: the count stays as it was, so want of
/// memory neither delays the person nor gives a guesser free tries.
#[test]
fn a_disk_attempt_that_failed_otherwise_changes_no_count() {
    let mut disk = DiskAttempts::default();
    let once = disk.attempt(at(10), || Err::<(), _>(WRONG));
    assert_eq!(once, Err(WRONG));
    let counted = disk;
    let failed = disk.attempt(at(20), || Err::<(), _>(NO_MEMORY));
    assert_eq!(failed, Err(NO_MEMORY));
    assert_eq!(disk, counted);
}

#[test]
fn the_disk_wait_starts_when_the_attempt_ends() {
    let now = core::cell::Cell::new(10);
    let mut disk = DiskAttempts::default();
    for _ in 0..attempts::FREE {
        let slow = disk.attempt(
            || now.get(),
            || {
                now.set(500);
                Err::<(), _>(WRONG)
            },
        );
        assert_eq!(slow, Err(WRONG));
    }
    let end = 500 + attempts::delay(attempts::FREE);
    assert_eq!(disk.attempt(at(end - 1), || Ok(())), Err(WAIT));
    assert_eq!(disk.attempt(at(end), || Ok(())), Ok(()));
}

#[test]
fn every_record_carries_its_kind() {
    assert_eq!(wrap_context("ana", Record::Key), "ana/key/1");
    assert_eq!(wrap_context("ana", Record::Recovery), "ana/recovery/1");
    assert_eq!(wrap_context("ana", Record::Pending), "ana/pending/1");
}

#[test]
fn a_record_starts_with_its_version() {
    let store = account();
    let record = store.read(&path("ana", "key")).unwrap();
    assert_eq!(record.len(), RECORD_SIZE);
    assert_eq!(record[0], RECORD_VERSION);
}

/// An account without a machine tag wraps its recovery code with the
/// machine secret too, the same secrets as its key record, so only the kind
/// tells the two apart.
#[test]
fn a_recovery_record_put_as_the_key_opens_nothing() {
    let store = Memory::default();
    rewrap(
        &store,
        attempt(b"code", Record::Recovery),
        &KEY_BYTES,
        &RANDOM,
        CHEAP,
    )
    .unwrap();
    let recovery = store.read(&path("ana", "recovery")).unwrap();
    store.write(&path("ana", "key"), &recovery).unwrap();
    let mut waits = Attempts::new(0);
    let as_key = attempt(b"code", Record::Key);
    assert_eq!(
        check_shown(&store, &mut waits, at(0), as_key, CHEAP),
        Err(WRONG)
    );
    rewrap(
        &store,
        attempt(b"right", Record::Key),
        &KEY_BYTES,
        &RANDOM,
        CHEAP,
    )
    .unwrap();
    let key = store.read(&path("ana", "key")).unwrap();
    store.write(&path("ana", "recovery"), &key).unwrap();
    let as_recovery = attempt(b"right", Record::Recovery);
    assert_eq!(
        check_shown(&store, &mut waits, at(0), as_recovery, CHEAP),
        Err(WRONG)
    );
}

/// A record of another version, or cut short or grown, as a write cut by a
/// power loss or an older format leaves it, is refused without trying the
/// password and without counting an attempt.
#[test]
fn a_record_of_another_version_or_size_is_refused_uncounted() {
    let store = account();
    let good = store.read(&path("ana", "key")).unwrap();
    let mut others = Vec::new();
    for version in [0, 2, 0xff] {
        let mut record = good.clone();
        record[0] = version;
        others.push(record);
    }
    others.push([good.as_slice(), &[0]].concat());
    let older = crate::RECORD;
    others.extend(
        (0..good.len())
            .filter(|&len| len != older)
            .map(|len| good[..len].to_vec()),
    );
    let mut waits = Attempts::new(0);
    for record in others {
        store.write(&path("ana", "key"), &record).unwrap();
        let attempt = attempt(b"right", Record::Key);
        assert_eq!(
            check_shown(&store, &mut waits, at(0), attempt, CHEAP),
            Err(TAMPERED),
            "{} bytes",
            record.len()
        );
    }
    assert_eq!(store.failures(), None);
}

/// A record made before records had a version, wrapped under the name
/// alone, is told apart from a damaged one and opens nothing.
#[test]
fn a_record_without_a_version_is_an_older_format() {
    let store = account();
    let older = crate::wrap("ana", b"right", &MACHINE, &RANDOM, &KEY_BYTES, CHEAP).unwrap();
    store.write(&path("ana", "key"), &older).unwrap();
    let mut waits = Attempts::new(0);
    let attempt = attempt(b"right", Record::Key);
    assert_eq!(
        check_shown(&store, &mut waits, at(0), attempt, CHEAP),
        Err(OLDER)
    );
    assert_eq!(store.failures(), None);
}

#[cfg(not(miri))]
proptest::proptest! {
    /// Any bytes read as a record either hold a wrapped key of the right
    /// size after version 1, or are refused.
    #[test]
    fn any_bytes_are_a_record_or_refused(bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..RECORD_SIZE + 4)) {
        match wrapped(&bytes) {
            Ok(inner) => {
                proptest::prop_assert_eq!(bytes.len(), RECORD_SIZE);
                proptest::prop_assert_eq!(bytes[0], RECORD_VERSION);
                proptest::prop_assert_eq!(inner, &bytes[1..]);
            }
            Err(failure) => proptest::prop_assert_eq!(
                failure,
                if bytes.len() == crate::RECORD { OLDER } else { TAMPERED }
            ),
        }
    }
}

/// An account made before accounts recorded their machine has its recovery
/// code wrapped with the machine secret too.
#[test]
fn an_older_account_ties_its_recovery_code_to_the_machine() {
    let store = Memory::default();
    let tied = attempt(b"code", Record::Recovery);
    rewrap(&store, tied, &KEY_BYTES, &RANDOM, CHEAP).unwrap();
    let mut waits = Attempts::new(0);
    let recovery = attempt(b"code", Record::Recovery);
    assert_eq!(
        check_shown(&store, &mut waits, at(0), recovery, CHEAP),
        Ok(KEY_BYTES)
    );
    let elsewhere = Attempt {
        machine: &[4; 32],
        ..recovery
    };
    assert_eq!(
        check_shown(&store, &mut waits, at(0), elsewhere, CHEAP),
        Err(WRONG)
    );
}

#[test]
fn an_attempt_never_shows_its_secrets() {
    let shown = alloc::format!("{:?}", attempt(b"hunter2", Record::Key));
    assert_eq!(shown, "Attempt { name: \"ana\", record: Key, .. }");
}

/// The wait after a wrong attempt starts when its slow hash has ended, not
/// when it began, so a hash as long as the delay does not eat the wait.
#[test]
fn a_wait_starts_once_the_hash_has_ended() {
    let store = account();
    let mut waits = Attempts::new(0);
    let hash = 5_000;
    let ticks = core::cell::Cell::new(0);
    let slow = || {
        ticks.set(ticks.get() + hash);
        ticks.get()
    };
    for _ in 0..attempts::FREE {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "only the wrong attempt it counts matters here"
        )]
        let _ = check_shown(
            &store,
            &mut waits,
            slow,
            attempt(b"wrong", Record::Key),
            CHEAP,
        );
    }
    let failed_at = ticks.get();
    let delay = attempts::delay(attempts::FREE);
    assert!(waits.waiting("ana", attempts::FREE, failed_at + delay - 1));
}

#[test]
fn a_name_that_could_leave_the_directory_is_refused() {
    let store = account();
    let mut waits = Attempts::new(0);
    let outside = Attempt {
        name: "../ana",
        ..attempt(b"right", Record::Key)
    };
    assert_eq!(
        check_shown(&store, &mut waits, at(0), outside, CHEAP),
        Err(BAD_NAME)
    );
    let wrapped = rewrap(&store, outside, &KEY_BYTES, &RANDOM, CHEAP);
    assert_eq!(wrapped, Err(BAD_NAME));
}

/// A password that could not be checked for want of memory is neither
/// right nor wrong: it answers [`NO_MEMORY`], leaves the count as it was and
/// starts no wait, so a machine short of memory locks nobody out.
#[test]
#[cfg_attr(
    miri,
    ignore = "Miri stops on an allocation no machine can make, where a real allocator fails it"
)]
fn no_memory_to_check_a_password_counts_no_attempt() {
    let unaffordable = Cost {
        memory_kib: u32::MAX,
        passes: 1,
        lanes: 1,
    };
    let store = account();
    let mut waits = Attempts::new(0);
    for password in [&b"right"[..], b"wrong"] {
        for _ in 0..8 {
            assert_eq!(
                check_shown(
                    &store,
                    &mut waits,
                    at(0),
                    attempt(password, Record::Key),
                    unaffordable
                ),
                Err(NO_MEMORY)
            );
            assert_eq!(store.failures(), Some(0));
        }
    }
    assert_eq!(
        check_shown(
            &store,
            &mut waits,
            at(0),
            attempt(b"right", Record::Key),
            CHEAP
        ),
        Ok(KEY_BYTES)
    );
}

const SECRET: [u8; PHRASE] = [5; PHRASE];

/// The account of [`account`] with [`SECRET`] as its recovery key.
fn with_words() -> Memory {
    let store = account();
    set_recovery_words(&store, "ana", &SECRET, &KEY_BYTES, &RANDOM, CHEAP).unwrap();
    store
}

fn recover(store: &Memory, typed: &str) -> Result<Key, Failure> {
    let attempt = Attempt {
        machine: &[4; 32],
        ..attempt(typed.as_bytes(), Record::Recovery)
    };
    check_shown(store, &mut Attempts::new(0), at(0), attempt, CHEAP)
}

#[test]
#[cfg_attr(miri, ignore = "each word reads the whole list")]
fn a_recovery_key_in_words_opens_the_account_on_any_machine() {
    let store = with_words();
    let words = phrase::write(&SECRET, Kind::User).expose().clone();
    assert_eq!(recover(&store, &words), Ok(KEY_BYTES));
    assert_eq!(recover(&store, &words.to_uppercase()), Ok(KEY_BYTES));
    assert_eq!(recover(&store, "code"), Err(MISTYPED), "the one before");
    assert_eq!(store.failures(), Some(0));
    let another = phrase::write(&[6; PHRASE], Kind::User).expose().clone();
    assert_eq!(recover(&store, &another), Err(WRONG));
    assert_eq!(store.failures(), Some(1));
}

/// A record with its words, as version 2 will always be: made at [`crate::COST`] and
/// checked by its digest.
#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_known_recovery_record_opens_with_its_words() {
    let store = Memory::default();
    set_recovery_words(&store, "ana", &SECRET, &KEY_BYTES, &RANDOM, crate::COST).unwrap();
    let record = store.read(&path("ana", "recovery")).unwrap();
    let digest = adkos_crypto::sha384(&record);
    assert_eq!(digest[..8], [53, 48, 76, 70, 112, 250, 58, 197]);
}

#[test]
#[cfg_attr(miri, ignore = "each word reads the whole list")]
fn a_mistyped_recovery_key_is_no_attempt() {
    let store = with_words();
    let device = phrase::write(&SECRET, Kind::Device).expose().clone();
    for typed in ["", "code", "abandon"] {
        assert_eq!(recover(&store, typed), Err(MISTYPED));
    }
    assert_eq!(recover(&store, &device), Err(DEVICE_PHRASE));
    let attempt = attempt(b"\xff", Record::Recovery);
    let mistyped = check_shown(&store, &mut Attempts::new(0), at(0), attempt, CHEAP);
    assert_eq!(mistyped, Err(MISTYPED));
    assert_eq!(store.failures(), None);
}

#[test]
#[cfg_attr(miri, ignore = "each word reads the whole list")]
fn a_recovery_key_in_words_is_what_the_document_says() {
    let store = with_words();
    let record = store.read(&path("ana", "recovery")).unwrap();
    let sealed = crate::wrap("ana/recovery/2", &SECRET, &[], &RANDOM, &KEY_BYTES, CHEAP);
    assert_eq!(record, [&[2][..], &sealed.unwrap()].concat());
    assert_eq!(record.len(), RECORD_SIZE);
    assert_eq!(
        set_recovery_words(&store, "a/b", &SECRET, &KEY_BYTES, &RANDOM, CHEAP),
        Err(BAD_NAME)
    );
}

#[test]
#[cfg_attr(miri, ignore = "each word reads the whole list")]
fn a_record_in_words_changed_or_put_elsewhere_opens_nothing() {
    let words = phrase::write(&SECRET, Kind::User).expose().clone();
    let store = with_words();
    let record = store.read(&path("ana", "recovery")).unwrap();
    for at in 0..record.len() {
        let mut changed = record.clone();
        changed[at] ^= 1;
        store.write(&path("ana", "recovery"), &changed).unwrap();
        let expected = if at == 0 { TAMPERED } else { WRONG };
        assert_eq!(recover(&store, &words), Err(expected), "{at}");
        store.write(&path("ana", "failures"), &[0; 4]).unwrap();
        store
            .write(&path("ana", "recovery"), &record[..at])
            .unwrap();
        let expected = if at == crate::RECORD { OLDER } else { TAMPERED };
        assert_eq!(recover(&store, &words), Err(expected), "{at}");
    }
    store.write(&path("ana", "key"), &record).unwrap();
    let as_key = attempt(words.as_bytes(), Record::Key);
    let opened = check_shown(&store, &mut Attempts::new(0), at(0), as_key, CHEAP);
    assert_eq!(opened, Err(TAMPERED));
}
