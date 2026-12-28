//! A volume of format 7 on a disk that whoever holds it damages at will, or
//! where a compromised release left a genuine transaction with any superblock,
//! numbers and blocks. Nothing may panic, no write may leave the volume, and
//! until such a transaction a block reads as what was committed or is refused.
#![no_main]

use std::collections::BTreeMap;

use adkos_crypto::{Secret, Xts, blake2b_keyed};
use adkos_fs::v7::crypt::Keys;
use adkos_fs::v7::groups::{GROUP, JOURNAL};
use adkos_fs::v7::journal::Descriptor;
use adkos_fs::v7::volume::{Device, Error, Identity, New, Volume};
use adkos_fs::v7::{BLOCK, Block, Refused};
use libfuzzer_sys::arbitrary::{Result, Unstructured};
use libfuzzer_sys::fuzz_target;

const BLOCKS: u64 = 2 * GROUP;
const SIGNED: usize = BLOCK - 32;
/// The most steps of a run, so that each one stays short.
const MAX_STEPS: usize = 24;
/// The first block of a new volume that nothing uses, and others under other
/// tree nodes, the last one of the volume included.
const PLACES: [u64; 5] = [650, 651, 900, GROUP + 136, BLOCKS - 1];

enum Step {
    Put(u8, u8),
    Write(u8, u8),
    Free(u8),
    Commit,
    Abort,
    Grow,
    Discard(u8),
    Remount,
    /// Changes a byte of the disk.
    Damage {
        block: u16,
        at: u16,
        by: u8,
    },
    /// Leaves a genuine transaction in the journal.
    Forge(Forged),
}

struct Forged {
    /// Bytes to set in the superblock, and where.
    superblock: Vec<(u16, u8)>,
    generation: u8,
    /// What each block holds, and where it goes.
    blocks: Vec<(u64, u8)>,
    /// Bytes to set in the descriptor, and where.
    descriptor: Vec<(u16, u8)>,
}

impl Step {
    fn read(input: &mut Unstructured<'_>) -> Result<Self> {
        Ok(match input.arbitrary::<u8>()? % 12 {
            0 => Self::Put(input.arbitrary()?, input.arbitrary()?),
            1 => Self::Write(input.arbitrary()?, input.arbitrary()?),
            2 => Self::Free(input.arbitrary()?),
            3 | 4 => Self::Commit,
            5 => Self::Abort,
            6 => Self::Remount,
            7 => Self::Damage {
                block: input.arbitrary()?,
                at: input.arbitrary()?,
                by: input.arbitrary()?,
            },
            10 => Self::Grow,
            11 => Self::Discard(input.arbitrary()?),
            _ => Self::Forge(Forged {
                superblock: input.arbitrary()?,
                generation: input.arbitrary()?,
                blocks: input.arbitrary()?,
                descriptor: input.arbitrary()?,
            }),
        })
    }
}

#[derive(Default)]
struct Disk(BTreeMap<u64, Block>);

impl Device for &mut Disk {
    fn read(&mut self, first: u64, blocks: &mut [Block]) -> bool {
        for (number, block) in (first..).zip(blocks) {
            assert!(number < BLOCKS);
            *block = self.0.get(&number).copied().unwrap_or([0x5a; BLOCK]);
        }
        true
    }

    fn write(&mut self, first: u64, blocks: &[Block]) -> bool {
        for (number, block) in (first..).zip(blocks) {
            assert!(number < BLOCKS);
            self.0.insert(number, *block);
        }
        true
    }

    fn flush(&mut self) -> bool {
        true
    }

    fn discard(&mut self, first: u64, len: u64) {
        for number in first..first + len {
            assert!(number < BLOCKS);
            self.0.remove(&number);
        }
    }
}

fn data() -> Xts {
    Xts::new(&std::array::from_fn(|at| at as u8))
}

fn keys() -> Keys {
    Keys {
        data: data(),
        tag: Secret::new([1; 32]),
        superblock: Secret::new([2; 32]),
        digest: Secret::new([3; 32]),
        log: Secret::new([4; 32]),
    }
}

const IDENTITY: Identity = Identity {
    suite: 1,
    volume: [9; 32],
    available: BLOCKS,
};

const NEW: New = New {
    name_key: [4; 16],
    epoch: 5,
    header_generation: 6,
    created: 7,
};

fn set(block: &mut [u8], changes: &[(u16, u8)]) {
    for (at, byte) in changes {
        block[usize::from(*at) % block.len()] = *byte;
    }
}

impl Forged {
    fn leave_on(&self, disk: &mut Disk) {
        let data = data();
        let Some(mut first) = disk.0.get(&0).copied() else {
            return;
        };
        data.decrypt(0, &mut first);
        let generation = u64::from_le_bytes(first[112..120].try_into().unwrap());
        let generation = generation.wrapping_add(u64::from(self.generation % 3));
        first[112..120].copy_from_slice(&generation.to_le_bytes());
        set(&mut first[..SIGNED], &self.superblock);
        let mut others: BTreeMap<u64, Block> = BTreeMap::new();
        for (number, byte) in self.blocks.iter().take(12) {
            others.insert(number % (BLOCKS + 200), [*byte; BLOCK]);
        }
        others.remove(&0);
        let numbers: Vec<[u8; 8]> = others.keys().map(|number| number.to_le_bytes()).collect();
        let parts = numbers.iter().zip(others.values());
        let parts: Vec<&[u8]> = parts
            .flat_map(|(at, block)| [&at[..], &block[..]])
            .collect();
        let mut digest = [0; 32];
        blake2b_keyed(&mut digest, &[3; 32], &parts);
        first[192..224].copy_from_slice(&digest);
        let (signed, tag) = first.split_last_chunk_mut().unwrap();
        blake2b_keyed(tag, &[2; 32], &[signed]);
        data.encrypt(0, &mut first);
        let descriptor = Descriptor {
            generation,
            numbers: [0].into_iter().chain(others.keys().copied()).collect(),
        };
        let mut descriptor = *descriptor.encode().unwrap();
        set(&mut descriptor, &self.descriptor);
        data.encrypt(JOURNAL, &mut descriptor);
        disk.0.insert(JOURNAL, descriptor);
        let blocks = [first].into_iter().chain(others.into_values());
        disk.0.extend((JOURNAL + 1..).zip(blocks));
    }
}

/// What fills each place: committed, and with the changes since.
#[derive(Clone, Copy, Default)]
struct Model {
    committed: [u8; PLACES.len()],
    changed: [u8; PLACES.len()],
}

fn place(at: u8) -> usize {
    usize::from(at) % PLACES.len()
}

fn change(volume: &mut Volume<&mut Disk>, model: &mut Model, step: &Step, is_forged: bool) {
    match *step {
        Step::Put(at, byte) => {
            if volume.put(PLACES[place(at)], &[byte; BLOCK]).is_ok() {
                model.changed[place(at)] = byte;
            }
        }
        Step::Write(at, byte) => {
            if volume.write(PLACES[place(at)], &[[byte; BLOCK]]).is_ok() {
                model.changed[place(at)] = byte;
            }
        }
        Step::Free(at) => {
            if volume.free(PLACES[place(at)]).is_ok() {
                model.changed[place(at)] = 0;
            }
        }
        Step::Commit => {
            if volume.commit().is_ok() {
                model.committed = model.changed;
            }
            model.changed = model.committed;
        }
        Step::Grow => {
            change(volume, model, &Step::Commit, is_forged);
            let _grown = volume.grow();
        }
        Step::Discard(at) => {
            if volume.discard(PLACES[place(at)], 1).is_ok() {
                assert!(is_forged || model.changed[place(at)] == 0);
            }
        }
        _ => {
            volume.abort();
            model.changed = model.committed;
        }
    }
}

fn check(volume: &mut Volume<&mut Disk>, model: &Model, is_forged: bool) {
    for (block, byte) in PLACES.into_iter().zip(model.changed) {
        let mut content = [0; BLOCK];
        match volume.read(block, &mut content) {
            Ok(()) => assert!(is_forged || content == [byte; BLOCK], "{block}"),
            Err(error) => assert!(matches!(error, Error::Refused(Refused::Corrupt))),
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let mut input = Unstructured::new(data);
    let mut steps = Vec::new();
    while !input.is_empty() && steps.len() < MAX_STEPS {
        let Ok(step) = Step::read(&mut input) else {
            break;
        };
        steps.push(step);
    }
    let mut disk = Disk::default();
    let smaller = Identity {
        available: GROUP,
        ..IDENTITY
    };
    let identity = if data.len().is_multiple_of(2) {
        smaller
    } else {
        IDENTITY
    };
    drop(
        Volume::create(&mut disk, keys(), identity, &NEW)
            .ok()
            .unwrap(),
    );
    let mut model = Model::default();
    let mut is_forged = false;
    let mut steps = steps.iter().peekable();
    while steps.peek().is_some() {
        let Ok(mut volume) = Volume::mount(&mut disk, keys(), IDENTITY) else {
            return;
        };
        model.changed = model.committed;
        check(&mut volume, &model, is_forged);
        let mut outside = None;
        for step in steps.by_ref() {
            if matches!(step, Step::Remount | Step::Damage { .. } | Step::Forge(_)) {
                outside = Some(step);
                break;
            }
            change(&mut volume, &mut model, step, is_forged);
        }
        check(&mut volume, &model, is_forged);
        drop(volume);
        match outside {
            Some(Step::Damage { block, at, by }) => {
                let block = disk.0.get_mut(&(u64::from(*block) % BLOCKS));
                if let Some(block) = block {
                    block[usize::from(*at) % BLOCK] ^= by;
                }
            }
            Some(Step::Forge(forged)) => {
                is_forged = true;
                forged.leave_on(&mut disk);
            }
            _ => {}
        }
    }
});
