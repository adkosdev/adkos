use core::cell::{Cell, RefCell};

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use super::*;
use crate::account::{NO_MEMORY, RECORD_SIZE, check, set_recovery_words};
use crate::attempts::Attempts;
use crate::phrase::{self, Kind, PHRASE};

const CHEAP: Cost = Cost {
    memory_kib: 8,
    passes: 1,
    lanes: 1,
};
const MACHINE: [u8; 32] = [3; 32];
const CUT: Failure = "power cut";

/// Files and directories in memory, the latter without content; every change
/// past `changes_left` fails, as after a power loss.
#[derive(Clone)]
struct Disk {
    entries: RefCell<BTreeMap<String, Option<Vec<u8>>>>,
    changes_left: Cell<usize>,
    reads_fail: Cell<Option<Failure>>,
}

impl Disk {
    const fn new() -> Self {
        Self {
            entries: RefCell::new(BTreeMap::new()),
            changes_left: Cell::new(usize::MAX),
            reads_fail: Cell::new(None),
        }
    }

    fn change(&self) -> Result<(), Failure> {
        let left = self.changes_left.get().checked_sub(1).ok_or(CUT)?;
        self.changes_left.set(left);
        Ok(())
    }

    /// Runs `step` on copies of this disk that lose power after 0 changes, 1,
    /// 2 and so on, and hands each to `after` with its power back, until one
    /// ends whole.
    fn cut_at_each_change(
        &self,
        step: impl Fn(&Self) -> Result<(), Failure>,
        after: impl Fn(&Self),
    ) {
        for changes in 0.. {
            let disk = self.clone();
            disk.changes_left.set(changes);
            let done = step(&disk);
            disk.changes_left.set(usize::MAX);
            after(&disk);
            if done.is_ok() {
                assert!(changes > 1, "the step changes more than one file");
                return;
            }
            assert!(matches!(done, Err(CUT | WAIT)), "{done:?}");
        }
    }
}

impl Store for Disk {
    fn read(&self, path: &str) -> Result<Vec<u8>, Failure> {
        if let Some(failure) = self.reads_fail.get() {
            return Err(failure);
        }
        let entry = self.entries.borrow().get(path).cloned();
        entry.flatten().ok_or(NOT_FOUND)
    }

    fn write(&self, path: &str, data: &[u8]) -> Result<(), Failure> {
        self.change()?;
        let data = Some(Vec::from(data));
        self.entries.borrow_mut().insert(String::from(path), data);
        Ok(())
    }
}

impl Homes for Disk {
    fn directory(&self, path: &str) -> Result<(), Failure> {
        self.change()?;
        let mut entries = self.entries.borrow_mut();
        entries.entry(String::from(path)).or_insert(None);
        Ok(())
    }

    fn remove(&self, path: &str) -> Result<(), Failure> {
        self.change()?;
        let inside = format!("{path}/");
        let mut entries = self.entries.borrow_mut();
        if entries.keys().any(|entry| entry.starts_with(&inside)) {
            return Err("not empty");
        }
        entries.remove(path);
        Ok(())
    }

    fn empty(&self, path: &str) -> Result<(), Failure> {
        self.change()?;
        let inside = format!("{path}/");
        let mut entries = self.entries.borrow_mut();
        entries.retain(|entry, _| !entry.starts_with(&inside));
        Ok(())
    }
}

/// The accounts on `disk`, with random bytes that never repeat across calls
/// with another `seed`.
fn accounts(
    disk: &Disk,
    seed: u8,
) -> Accounts<'_, Disk, impl FnMut(&mut [u8]) -> Result<(), Failure>> {
    let mut next = u16::from(seed) << 8;
    Accounts {
        store: disk,
        random: move |bytes: &mut [u8]| {
            next = next.wrapping_add(1);
            for (at, byte) in bytes.iter_mut().enumerate() {
                *byte = next.to_le_bytes()[at % 2];
            }
            Ok(())
        },
        cost: CHEAP,
    }
}

fn owner(password: &str) -> Owner<'_> {
    Owner {
        name: "ana",
        password,
        machine: &MACHINE,
    }
}

/// The key `secret` opens in `record` of account `ana`, on `machine`.
fn open(disk: &Disk, record: Record, secret: &str, machine: &[u8]) -> Result<Key, Failure> {
    let attempt = Attempt {
        name: "ana",
        record,
        password: secret.as_bytes(),
        machine,
    };
    check(disk, &mut Attempts::new(0), || 0, attempt, CHEAP).map(|key| *key.expose())
}

fn claim(disk: &Disk, code: &str, seed: u8) -> Result<(Secret<String>, Secret<Key>), Failure> {
    accounts(disk, seed).claim(owner("chosen"), || {
        open(disk, Record::Pending, code, &MACHINE).map(|_| ())
    })
}

#[test]
fn a_new_account_opens_with_its_password_and_its_code() {
    let disk = Disk::new();
    let (code, key) = accounts(&disk, 1).create(owner("right")).unwrap();
    assert_eq!(
        open(&disk, Record::Key, "right", &MACHINE),
        Ok(*key.expose())
    );
    assert_eq!(
        open(&disk, Record::Recovery, code.expose(), &[4; 32]),
        Ok(*key.expose()),
        "the code opens it on another machine secret"
    );
    assert_eq!(accounts(&disk, 1).exists("ana"), Ok(true));
    assert_eq!(accounts(&disk, 1).is_pending("ana"), Ok(false));
    assert_eq!(accounts(&disk, 1).standing("ana"), Ok(Standing::Ready));
    assert_eq!(accounts(&disk, 1).standing("eva"), Ok(Standing::Broken));
    assert_eq!(accounts(&disk, 1).exists("eva"), Ok(false));
    assert_eq!(accounts(&disk, 1).is_pending("eva"), Ok(false));
    disk.write("/users/ana/pending", b"left by a claim cut short")
        .unwrap();
    assert_eq!(accounts(&disk, 1).is_pending("ana"), Ok(false));
}

#[test]
fn an_account_is_not_made_over_another() {
    let disk = Disk::new();
    let (_, key) = accounts(&disk, 1).create(owner("right")).unwrap();
    assert_eq!(
        accounts(&disk, 2).create(owner("other")).err(),
        Some(EXISTS)
    );
    let pending = accounts(&disk, 2).create_pending("ana", &MACHINE);
    assert_eq!(pending.err(), Some(EXISTS));
    assert_eq!(
        open(&disk, Record::Key, "right", &MACHINE),
        Ok(*key.expose())
    );
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_pending_account_is_claimed_once_with_its_code() {
    let disk = Disk::new();
    let code = accounts(&disk, 1).create_pending("ana", &MACHINE).unwrap();
    assert_eq!(accounts(&disk, 1).is_pending("ana"), Ok(true));
    assert_eq!(accounts(&disk, 1).standing("ana"), Ok(Standing::Pending));
    assert_eq!(accounts(&disk, 1).exists("ana"), Ok(true));
    let throwaway = open(&disk, Record::Pending, code.expose(), &MACHINE).unwrap();

    assert_eq!(claim(&disk, "guess", 2).err(), Some(WRONG));
    assert_eq!(accounts(&disk, 1).is_pending("ana"), Ok(true));

    let (recovery, key) = claim(&disk, code.expose(), 2).unwrap();
    assert_ne!(throwaway, *key.expose());
    assert_ne!(recovery.expose(), code.expose());
    assert_eq!(
        open(&disk, Record::Key, "chosen", &MACHINE),
        Ok(*key.expose())
    );
    assert_eq!(
        open(&disk, Record::Pending, code.expose(), &MACHINE),
        Err(NOT_FOUND)
    );
    assert_eq!(claim(&disk, code.expose(), 3).err(), Some(EXISTS));
}

#[test]
fn an_account_that_is_not_there_is_not_claimed() {
    assert_eq!(claim(&Disk::new(), "code", 1).err(), Some(NOT_FOUND));
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_claim_cut_short_is_claimed_again_or_has_its_recovery() {
    let disk = Disk::new();
    let code = accounts(&disk, 1).create_pending("ana", &MACHINE).unwrap();
    disk.cut_at_each_change(
        |disk| claim(disk, code.expose(), 2).map(|_| ()),
        |disk| {
            if accounts(disk, 3).is_pending("ana").unwrap() {
                let (_, key) = claim(disk, code.expose(), 3).unwrap();
                assert_eq!(
                    open(disk, Record::Key, "chosen", &MACHINE),
                    Ok(*key.expose())
                );
            } else {
                let key = open(disk, Record::Key, "chosen", &MACHINE).unwrap();
                let (recovery, _) = accounts(&Disk::new(), 2).create(owner("chosen")).unwrap();
                assert_eq!(
                    open(disk, Record::Recovery, recovery.expose(), &MACHINE),
                    Ok(key)
                );
            }
        },
    );
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn an_account_cut_short_as_it_is_made_is_made_again() {
    Disk::new().cut_at_each_change(
        |disk| {
            accounts(disk, 1)
                .create_pending("ana", &MACHINE)
                .map(|_| ())
        },
        |disk| {
            if !accounts(disk, 2).exists("ana").unwrap() {
                accounts(disk, 2).create_pending("ana", &MACHINE).unwrap();
            }
            assert_eq!(
                open(disk, Record::Pending, "guess", &MACHINE),
                Err(WRONG),
                "it waits for its code"
            );
        },
    );
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_removal_cut_short_leaves_nothing_that_opens_the_next_account() {
    let disk = Disk::new();
    let code = accounts(&disk, 1).create_pending("ana", &MACHINE).unwrap();
    let (recovery, _) = claim(&disk, code.expose(), 2).unwrap();
    disk.write("/users/ana/home/note", b"text").unwrap();
    removes_all(&disk, recovery.expose());
    disk.write("/users/ana/pending", b"left by a claim cut short")
        .unwrap();
    removes_all(&disk, recovery.expose());
}

/// Checks that removing the account on `disk`, whole or cut short and asked
/// for again while it exists, leaves nothing its `recovery` code opens in the
/// next account of its name.
fn removes_all(disk: &Disk, recovery: &str) {
    disk.cut_at_each_change(
        |disk| accounts(disk, 3).remove("ana"),
        |disk| {
            assert_eq!(accounts(disk, 3).is_pending("ana"), Ok(false));
            if accounts(disk, 3).exists("ana").unwrap() {
                accounts(disk, 3).remove("ana").unwrap();
            } else {
                assert_eq!(disk.read(&path("ana", "recovery")), Err(NOT_FOUND));
            }
            accounts(disk, 4).create_pending("ana", &MACHINE).unwrap();
            assert_eq!(accounts(disk, 4).is_pending("ana"), Ok(true));
            assert_eq!(
                open(disk, Record::Recovery, recovery, &MACHINE),
                Err(NOT_FOUND),
                "the old account's code finds nothing in the new one"
            );
            assert_eq!(disk.read("/users/ana/home/note"), Err(NOT_FOUND));
        },
    );
    let whole = disk.clone();
    accounts(&whole, 3).remove("ana").unwrap();
    assert!(whole.entries.borrow().is_empty());
}

#[test]
fn a_recovery_record_left_alone_opens_no_new_account() {
    let disk = Disk::new();
    let (code, _) = accounts(&disk, 1).create(owner("right")).unwrap();
    disk.remove(&path("ana", "key")).unwrap();
    accounts(&disk, 2).create_pending("ana", &MACHINE).unwrap();
    assert_eq!(
        open(&disk, Record::Recovery, code.expose(), &MACHINE),
        Err(NOT_FOUND)
    );
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn an_account_cut_short_as_it_is_created_is_whole_or_made_again() {
    Disk::new().cut_at_each_change(
        |disk| accounts(disk, 1).create(owner("right")).map(|_| ()),
        |disk| {
            if !accounts(disk, 2).exists("ana").unwrap() {
                accounts(disk, 2).create(owner("right")).unwrap();
            }
            let key = open(disk, Record::Key, "right", &MACHINE).unwrap();
            let recovery = disk.read(&path("ana", "recovery")).unwrap();
            assert_eq!(recovery.len(), RECORD_SIZE);
            assert_ne!(key, [0; KEY]);
        },
    );
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_recovery_cut_short_is_done_again_with_the_same_code() {
    let disk = Disk::new();
    let (code, key) = accounts(&disk, 1).create(owner("lost")).unwrap();
    let moved = Owner {
        machine: &[4; 32],
        ..owner("new")
    };
    let recover = |disk: &Disk| {
        let key = open(disk, Record::Recovery, code.expose(), moved.machine)?;
        accounts(disk, 2).recover(moved, code.expose(), &key)
    };
    disk.cut_at_each_change(recover, |disk| {
        recover(disk).unwrap();
        assert_eq!(
            open(disk, Record::Key, "new", moved.machine),
            Ok(*key.expose())
        );
        assert_eq!(open(disk, Record::Key, "lost", moved.machine), Err(WRONG));
    });
}

/// The account is of a machine that is gone, and one that recorded none.
#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn words_recover_an_account_time_after_time_however_they_are_typed() {
    let disk = Disk::new();
    let (_, key) = accounts(&disk, 1).create(owner("lost")).unwrap();
    let secret = [5; PHRASE];
    set_recovery_words(
        &disk,
        "ana",
        &secret,
        key.expose(),
        &[9; WRAP_RANDOM],
        CHEAP,
    )
    .unwrap();
    let record = disk.read(&path("ana", "recovery")).unwrap();
    let words = phrase::write(&secret, Kind::User).expose().clone();
    let short: Vec<_> = words
        .split(' ')
        .map(|word| word.get(..4).unwrap_or(word))
        .collect();
    let recover = |disk: &Disk, typed: &str, machine: &[u8; 32]| {
        let moved = Owner {
            machine,
            ..owner("new")
        };
        let key = open(disk, Record::Recovery, typed, machine)?;
        accounts(disk, 2).recover(moved, typed, &key)
    };
    let typed = [short.join("\t"), words.to_uppercase(), words];
    for (typed, machine) in typed.iter().zip([[4; 32], [6; 32], [7; 32]]) {
        disk.remove(&path("ana", "machine")).unwrap();
        disk.cut_at_each_change(
            |disk| recover(disk, typed, &machine),
            |disk| recover(disk, typed, &machine).unwrap(),
        );
        recover(&disk, typed, &machine).unwrap();
        assert_eq!(open(&disk, Record::Key, "new", &machine), Ok(*key.expose()));
        assert_eq!(disk.read(&path("ana", "recovery")).unwrap(), record);
    }
}

#[test]
fn the_owner_removes_an_account_whose_records_no_password_opens() {
    let disk = Disk::new();
    accounts(&disk, 1).create(owner("right")).unwrap();
    let refused = |password, machine: &[u8]| {
        let failure = open(&disk, Record::Key, password, machine).unwrap_err();
        assert!(owner_may_remove(failure), "{failure}");
        failure
    };
    assert_eq!(refused("wrong", &MACHINE), WRONG);
    assert_eq!(refused("right", &[4; 32]), TPM_CHANGED);
    for (size, failure) in [(1, TAMPERED), (crate::RECORD, OLDER)] {
        disk.write(&path("ana", "key"), &alloc::vec![0; size])
            .unwrap();
        assert_eq!(refused("right", &MACHINE), failure);
    }
    disk.remove(&path("ana", "key")).unwrap();
    assert_eq!(refused("right", &MACHINE), NOT_FOUND);
    assert!(owner_may_remove(WAIT));
    for failure in [NO_MEMORY, "storage device", CUT] {
        assert!(!owner_may_remove(failure), "{failure}");
    }
}

#[test]
#[cfg_attr(miri, ignore = "Argon2id takes too long")]
fn a_new_password_or_code_replaces_only_its_own() {
    let disk = Disk::new();
    let (code, key) = accounts(&disk, 1).create(owner("first")).unwrap();
    let key = *key.expose();
    accounts(&disk, 2)
        .set_password(owner("second"), &key)
        .unwrap();
    assert_eq!(open(&disk, Record::Key, "first", &MACHINE), Err(WRONG));
    assert_eq!(open(&disk, Record::Key, "second", &MACHINE), Ok(key));
    assert_eq!(
        open(&disk, Record::Recovery, code.expose(), &MACHINE),
        Ok(key)
    );
    let renewed = accounts(&disk, 3)
        .renew_recovery("ana", &MACHINE, &key)
        .unwrap();
    assert_eq!(
        open(&disk, Record::Recovery, code.expose(), &MACHINE),
        Err(WRONG)
    );
    assert_eq!(
        open(&disk, Record::Recovery, renewed.expose(), &[4; 32]),
        Ok(key)
    );
    assert_eq!(open(&disk, Record::Key, "second", &MACHINE), Ok(key));
}

#[test]
fn no_account_is_made_without_random_bytes() {
    let disk = Disk::new();
    let mut accounts = Accounts {
        store: &disk,
        random: |_: &mut [u8]| Err("entropy"),
        cost: CHEAP,
    };
    assert_eq!(accounts.create(owner("right")).err(), Some("entropy"));
    assert_eq!(accounts.exists("ana"), Ok(false));
}

#[test]
fn an_owner_is_shown_without_its_secrets() {
    assert_eq!(
        format!("{:?}", owner("right")),
        "Owner { name: \"ana\", .. }"
    );
}

#[test]
fn a_damaged_or_older_record_is_a_broken_account_and_a_failed_read_is_not() {
    let disk = Disk::new();
    accounts(&disk, 1).create(owner("right")).unwrap();
    let whole = disk.read("/users/ana/key").unwrap();
    disk.reads_fail.set(Some("storage device"));
    let failed = accounts(&disk, 1).standing("ana");
    assert_eq!(failed, Err("storage device"));
    disk.reads_fail.set(None);
    for damaged in [&[][..], &whole[..1], &whole[1..], &whole[..whole.len() - 1]] {
        disk.write("/users/ana/key", damaged).unwrap();
        let standing = accounts(&disk, 1).standing("ana");
        assert_eq!(standing, Ok(Standing::Broken), "{} bytes", damaged.len());
    }
}
