//! A volume whose power goes at any write or flush, against a model of what
//! its commits hold. Each run is small; `PROPTEST_CASES` widens it, and the
//! nightly run sets it high. Miri would take hours over them and runs the unit
//! tests instead.
#![cfg(not(miri))]

extern crate std;

use std::collections::BTreeMap;
use std::vec::Vec;

use proptest::prelude::*;

use super::super::groups::GROUP;
use super::tests::{Disk, NEW, content, create, filled, identity, keys, mounted};
use super::*;

const BLOCKS: u64 = 2 * GROUP;
/// Blocks under two leaves of the first group and one of the second.
const PLACES: [u64; 6] = [700, 701, 1000, 1001, GROUP + 136, 2 * GROUP - 1];

/// What fills each place, zeros where nothing was written, and the epoch.
type State = ([u8; PLACES.len()], u64);

#[derive(Debug, Clone)]
enum Change {
    Put(usize, u8),
    /// Written straight to its place, which only a free one takes.
    Write(usize, u8),
    Free(usize),
    Epoch(u64),
}

fn change() -> impl Strategy<Value = Change> {
    let place = 0..PLACES.len();
    prop_oneof![
        (place.clone(), 1..=255_u8).prop_map(|(at, byte)| Change::Put(at, byte)),
        (place.clone(), 1..=255_u8).prop_map(|(at, byte)| Change::Write(at, byte)),
        place.prop_map(Change::Free),
        (0..9_u64).prop_map(Change::Epoch),
    ]
}

/// Makes `changes` in `volume` and in the `state` in force.
fn apply(
    volume: &mut Volume<&mut Disk>,
    changes: &[Change],
    in_force: &State,
) -> Result<State, Error> {
    let mut state = *in_force;
    for change in changes {
        match *change {
            Change::Put(at, byte) => {
                volume.put(PLACES[at], &[byte; BLOCK])?;
                state.0[at] = byte;
            }
            Change::Write(at, byte) => {
                let written = volume.write(PLACES[at], &[[byte; BLOCK]]);
                if in_force.0[at] == 0 {
                    written?;
                    state.0[at] = byte;
                } else if written != Err(Error::Device) {
                    assert_eq!(written, Err(CORRUPT));
                }
            }
            Change::Free(at) => {
                volume.free(PLACES[at])?;
                state.0[at] = 0;
            }
            Change::Epoch(epoch) => {
                volume.superblock_mut()?.epoch = epoch;
                state.1 = epoch;
            }
        }
    }
    Ok(state)
}

fn read(volume: &mut Volume<&mut Disk>) -> State {
    let places = PLACES.map(|block| filled(volume, block).unwrap());
    (places, volume.superblock().unwrap().epoch)
}

/// A disk whose power goes after `left` operations.
#[derive(Debug, Clone, Copy)]
struct Cut {
    left: usize,
    lands: u64,
    torn: usize,
}

fn cut() -> impl Strategy<Value = Cut> {
    let lands = prop_oneof![Just(0), Just(u64::MAX), any::<u64>()];
    let torn = prop_oneof![Just(0), Just(512), Just(4095), 0..BLOCK];
    (0..60_usize, lands, torn).prop_map(|(left, lands, torn)| Cut { left, lands, torn })
}

impl Cut {
    fn set(self, disk: &mut Disk) {
        disk.left = Some(self.left);
        disk.lands = self.lands;
        disk.torn = self.torn;
    }
}

fn power_back(disk: &mut Disk) {
    disk.lose_power();
    disk.left = None;
    disk.torn = 0;
}

/// Commits each of `commits` until the power goes, and checks what is left
/// after it, and again after it goes during the change that repairs it.
fn check(disk: &mut Disk, commits: &[Vec<Change>], first: Cut, second: Cut) {
    let mut volume = mounted(disk, BLOCKS);
    let mut state = read(&mut volume);
    let mut under_way = state;
    first.set(volume.device);
    for changes in commits {
        let Ok(next) = apply(&mut volume, changes, &state) else {
            break;
        };
        under_way = next;
        if volume.commit().is_err() {
            break;
        }
        state = next;
    }
    drop(volume);
    power_back(disk);

    let found = read(&mut mounted(&mut disk.clone(), BLOCKS));
    assert!(
        found == state || found == under_way,
        "{found:?} {state:?} {under_way:?}"
    );
    let mut volume = mounted(disk, BLOCKS);
    assert_eq!(read(&mut volume), found);
    second.set(volume.device);
    let _refused = volume.commit();
    drop(volume);
    power_back(disk);
    let mut volume = mounted(disk, BLOCKS);
    assert_eq!(read(&mut volume), found);
    volume.put(PLACES[0], &[9; BLOCK]).unwrap();
    volume.commit().unwrap();
    assert_eq!(filled(&mut volume, PLACES[0]), Ok(9));
}

fn new_disk() -> Disk {
    let mut disk = Disk::default();
    drop(create(&mut disk, BLOCKS));
    disk.settle();
    disk
}

proptest! {
    #[test]
    fn a_power_cut_keeps_whole_commits(
        commits in prop::collection::vec(prop::collection::vec(change(), 1..5), 1..5),
        first in cut(),
        second in cut(),
    ) {
        check(&mut new_disk(), &commits, first, second);
    }

    #[test]
    fn a_disk_that_refuses_for_a_while_loses_no_commit(
        commits in prop::collection::vec(
            (prop::collection::vec(change(), 1..5), prop::option::of(0..25_usize)),
            1..7,
        ),
        forgets in any::<bool>(),
        lands in any::<u64>(),
    ) {
        let mut disk = new_disk();
        disk.forgets = forgets;
        disk.lands = lands;
        let mut volume = mounted(&mut disk, BLOCKS);
        let mut state = read(&mut volume);
        for (changes, left) in commits {
            volume.device.left = left;
            let next = apply(&mut volume, &changes, &state);
            let committed = next.is_ok() && volume.commit().is_ok();
            volume.device.left = None;
            volume.abort();
            let found = read(&mut volume);
            let expected = next.unwrap_or(state);
            prop_assert!(found == expected || (!committed && found == state));
            state = found;
        }
        drop(volume);
        disk.settle();
        prop_assert_eq!(read(&mut mounted(&mut disk, BLOCKS)), state);
    }
}

/// Every operation of making a volume on an empty disk.
#[test]
fn a_power_cut_while_making_a_volume_leaves_none_or_an_empty_one() {
    let empty = read(&mut mounted(&mut new_disk(), BLOCKS));
    let mut refused = false;
    let mut made = false;
    for left in 0..20 {
        for lands in [0, u64::MAX, 0x5555_5555_5555_5555, 1, 2, 4, 8, !1, !2, !4] {
            for torn in [0, 512, 4095] {
                let mut disk = Disk::default();
                Cut { left, lands, torn }.set(&mut disk);
                let _cut = Volume::create(&mut disk, keys(), identity(BLOCKS), &NEW).is_ok();
                power_back(&mut disk);
                match Volume::mount(&mut disk, keys(), identity(BLOCKS)) {
                    Ok(mut volume) => {
                        assert_eq!(read(&mut volume), empty);
                        let inodes = volume.space.journal().blocks().end;
                        assert_eq!(content(&mut volume, inodes), Ok(*new_inodes(NEW.created)));
                        made = true;
                    }
                    Err(error) => {
                        assert_eq!(error, CORRUPT);
                        refused = true;
                    }
                }
                assert_eq!(read(&mut create(&mut disk, BLOCKS)), empty);
            }
        }
    }
    assert!(refused && made);
}

/// Every operation of one commit, with the writes since the last flush landing
/// in many ways.
#[test]
fn a_power_cut_at_each_step_keeps_the_commit_before_or_after() {
    let settled = new_disk();
    let commits = [
        std::vec![Change::Write(0, 1), Change::Put(4, 2), Change::Epoch(8)],
        std::vec![Change::Free(0), Change::Write(1, 3), Change::Put(4, 4)],
    ];
    let mut patterns: Vec<u64> = std::vec![0, u64::MAX, 0x5555_5555_5555_5555];
    patterns.extend((0..12).map(|bit| 1 << bit));
    patterns.extend((0..12).map(|bit| !(1 << bit)));
    let mut seen = BTreeMap::new();
    for left in 0..45 {
        for lands in &patterns {
            for torn in [0, 512, 4095] {
                let mut disk = settled.clone();
                let lands = *lands;
                let first = Cut { left, lands, torn };
                let second = Cut {
                    left: left % 12,
                    lands: !lands,
                    torn,
                };
                check(&mut disk, &commits, first, second);
                *seen.entry(left).or_insert(0) += 1;
            }
        }
    }
    assert_eq!(seen.len(), 45);
}
