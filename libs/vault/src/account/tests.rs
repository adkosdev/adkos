use core::cell::RefCell;

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use super::*;
use crate::{KEY, RECORD};

const CHEAP: Cost = Cost {
    memory_kib: if cfg!(miri) { 8 } else { 64 },
    passes: 1,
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
        Some(u32::from_le_bytes(bytes.try_into().ok()?))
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
        check(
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
        check(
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
        check(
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
            check(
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
            check(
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
    let early = check(
        &store,
        &mut waits,
        at(delay - 1),
        attempt(b"right", Record::Key),
        CHEAP,
    );
    assert_eq!(early, Err(WAIT));
    assert_eq!(store.failures(), Some(attempts::FREE));
    let on_time = check(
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
        let _ = check(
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
        check(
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
        check(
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
        check(&store, &mut waits, at(0), elsewhere, CHEAP),
        Err(TPM_CHANGED)
    );
    assert_eq!(store.failures(), None);
    let recovery = Attempt {
        machine: &[4; 32],
        ..attempt(b"code", Record::Recovery)
    };
    assert_eq!(
        check(&store, &mut waits, at(0), recovery, CHEAP),
        Ok(KEY_BYTES)
    );
}

#[test]
fn a_record_moved_to_another_name_or_kind_opens_nothing() {
    let store = account();
    let pending = attempt(b"one-use", Record::Pending);
    rewrap(&store, pending, &KEY_BYTES, &RANDOM, CHEAP).unwrap();
    let moved = store.read(&path("ana", "pending")).unwrap();
    assert_eq!(moved.len(), RECORD);
    store.write(&path("ana", "key"), &moved).unwrap();
    let mut waits = Attempts::new(0);
    assert_eq!(
        check(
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
    assert_eq!(check(&store, &mut waits, at(0), as_bob, CHEAP), Err(WRONG));
}

#[test]
fn a_missing_record_is_not_found_and_not_counted() {
    let store = account();
    let mut waits = Attempts::new(0);
    assert_eq!(
        check(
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
        assert!(!disk.waiting(10));
        disk.failed(10);
    }
    assert!(disk.waiting(10));
    assert!(!disk.waiting(10 + attempts::delay(attempts::FREE)));
    disk.succeeded();
    assert!(!disk.waiting(10));
    assert_eq!(disk, DiskAttempts::default());
}

#[test]
fn only_a_pending_record_carries_its_kind() {
    assert_eq!(wrap_context("ana", Record::Key), "ana");
    assert_eq!(wrap_context("ana", Record::Recovery), "ana");
    assert_eq!(wrap_context("ana", Record::Pending), "ana/pending");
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
        check(&store, &mut waits, at(0), recovery, CHEAP),
        Ok(KEY_BYTES)
    );
    let elsewhere = Attempt {
        machine: &[4; 32],
        ..recovery
    };
    assert_eq!(
        check(&store, &mut waits, at(0), elsewhere, CHEAP),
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
        let _ = check(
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
        check(&store, &mut waits, at(0), outside, CHEAP),
        Err(BAD_NAME)
    );
    let wrapped = rewrap(&store, outside, &KEY_BYTES, &RANDOM, CHEAP);
    assert_eq!(wrapped, Err(BAD_NAME));
}
