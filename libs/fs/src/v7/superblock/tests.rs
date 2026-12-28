#![expect(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    reason = "places in one block"
)]

extern crate std;

use std::vec::Vec;

use super::super::groups::GROUP;
use super::*;

const TAG_KEY: [u8; KEY] = [7; KEY];

/// A superblock with a value of its own in each field.
fn superblock() -> Superblock {
    Superblock {
        space: Space::new(0x1_0000, Journal::for_volume(0x1_0000)).unwrap(),
        flags: Flags::default(),
        suite: 1,
        volume: core::array::from_fn(|at| at as u8 + 1),
        name_key: core::array::from_fn(|at| at as u8 + 101),
        generation: 2,
        epoch: 3,
        header_generation: 4,
        first_unfinished: 5,
        first_free: 6,
        inodes: 32,
        root: [8; TAG],
        digest: [9; TAG],
        inode_file: Inode {
            kind: Kind::File,
            size: 32 * 256,
            created: 0x0a0b,
            ..Inode::default()
        },
    }
}

fn stored(superblock: &Superblock) -> Block {
    let mut raw = [0; BLOCK];
    superblock.encode(&mut raw, &TAG_KEY);
    raw
}

/// How many cases each one tried stands for: the tag of a block is slow
/// under Miri.
const STEP: usize = if cfg!(miri) { 21 } else { 1 };

/// What `raw` with `bytes` at `at` and a genuine tag is read as.
fn changed(raw: &Block, at: usize, bytes: &[u8]) -> Result<Superblock, Refused> {
    let mut raw = *raw;
    raw[at..at + bytes.len()].copy_from_slice(bytes);
    let tag = own_tag(&raw, &TAG_KEY);
    raw[OWN_TAG..].copy_from_slice(&tag);
    Superblock::decode(&raw, &TAG_KEY)
}

#[test]
fn the_bytes_are_where_the_document_says() {
    let raw = stored(&superblock());
    assert_eq!(raw[..8], *b"adkfs\0\0\x07");
    let number = |at| adkos_bytes::Fields::new(&raw).u64_le(at).unwrap();
    let first: Vec<u64> = (8..64).step_by(8).map(number).collect();
    let (slots, log) = (496, 0x1_0000 / 64 - 497);
    assert_eq!(first, [0x1_0000, 136, slots | log << 32, 0, 0, 0, 1]);
    assert_eq!((raw[64], raw[95], raw[96], raw[111]), (1, 32, 101, 116));
    let second: Vec<u64> = (112..160).step_by(8).map(number).collect();
    assert_eq!(second, [2, 3, 4, 5, 6, 32]);
    assert!(raw[160..192].iter().all(|byte| *byte == 8));
    assert!(raw[192..224].iter().all(|byte| *byte == 9));
    assert_eq!((raw[224], raw[248], raw[249]), (1, 0x0b, 0x0a));
    assert!(raw[480..4064].iter().all(|byte| *byte == 0));
    assert_eq!(Superblock::decode(&raw, &TAG_KEY), Ok(superblock()));
}

#[test]
fn a_changed_byte_or_another_key_is_refused() {
    let right = stored(&superblock());
    for at in (0..BLOCK).step_by(if cfg!(miri) { BLOCK } else { 1 }) {
        let mut raw = right;
        raw[at] ^= 1;
        assert_eq!(
            Superblock::decode(&raw, &TAG_KEY),
            Err(Refused::Corrupt),
            "{at}"
        );
    }
    let other = Superblock::decode(&right, &[8; KEY]);
    assert_eq!(other, Err(Refused::Corrupt));
}

#[test]
fn a_genuine_superblock_that_breaks_a_rule_is_refused() {
    let right = stored(&superblock());
    let cases = [
        (7, &[6][..]),
        (8, &(GROUP + 1).to_le_bytes()),
        (8, &0_u64.to_le_bytes()),
        (16, &[137]),
        (8, &0x8000_u64.to_le_bytes()),
        (24, &[0]),
        (28, &[0, 0]),
        (58, &[1]),
        (63, &[1]),
        (136, &[32]),
        (144, &[32]),
        (152, &[16]),
        (224, &[2]),
        (240, &[1]),
        (225, &[1]),
        (480, &[1]),
        (487, &[1]),
        (488, &[1]),
        (551, &[1]),
        (552, &[1]),
        (4063, &[1]),
    ];
    for (at, bytes) in cases.into_iter().step_by(STEP) {
        assert_eq!(changed(&right, at, bytes), Err(Refused::Corrupt), "{at}");
    }
}

#[test]
fn an_inode_file_of_part_of_a_block_or_none_is_refused() {
    let odd = Superblock {
        inodes: 24,
        inode_file: Inode {
            size: 24 * 256,
            ..superblock().inode_file
        },
        ..superblock()
    };
    let none = Superblock {
        inodes: 0,
        first_free: 0,
        first_unfinished: 0,
        inode_file: Inode {
            size: 0,
            ..superblock().inode_file
        },
        ..superblock()
    };
    for wrong in [odd, none].into_iter().step_by(STEP) {
        let read = Superblock::decode(&stored(&wrong), &TAG_KEY);
        assert_eq!(read, Err(Refused::Corrupt));
    }
}

#[test]
fn an_unknown_feature_says_what_may_still_be_done() {
    for bit in [1, 1 << 63] {
        let compat = Flags {
            compat: bit,
            ..Flags::default()
        };
        let ro_compat = Flags {
            ro_compat: bit,
            ..Flags::default()
        };
        let incompat = Flags {
            incompat: bit,
            ..Flags::default()
        };
        assert_eq!(incompat.access(), Err(Refused::Unsupported));
        assert_eq!(compat.access(), Ok(Access::Write));
        assert_eq!(ro_compat.access(), Ok(Access::Read));
        assert_eq!(compat.reserved(), Reserved::Any);
        assert_eq!(compat.reserved_elsewhere(), Reserved::Zero);
        assert_eq!(ro_compat.reserved(), Reserved::Any);
        assert_eq!(ro_compat.reserved_elsewhere(), Reserved::Any);
    }
    let both = Flags {
        compat: 1,
        ro_compat: 1,
        incompat: 0,
    };
    assert_eq!(both.reserved(), Reserved::Any);
    let none = Flags::default();
    assert_eq!(
        (none.access(), none.reserved()),
        (Ok(Access::Write), Reserved::Zero)
    );
    assert_eq!(none.reserved_elsewhere(), Reserved::Zero);
}

#[test]
fn an_unknown_feature_is_read_or_refuses_the_volume() {
    let cases = [1, 1 << 63].map(|bit| {
        [(0, bit, 0), (bit, 0, 0), (0, 0, bit)].map(|(compat, ro_compat, incompat)| Flags {
            compat,
            ro_compat,
            incompat,
        })
    });
    for flags in cases.into_iter().flatten().step_by(STEP) {
        let raw = stored(&Superblock {
            flags,
            ..superblock()
        });
        let read = Superblock::decode(&raw, &TAG_KEY).map(|read| read.flags);
        assert_eq!(read, flags.access().map(|_| flags));
    }
}

/// The superblock of a volume with a `compat` feature of a later release.
fn later() -> Superblock {
    Superblock {
        flags: Flags {
            compat: 1,
            ..Flags::default()
        },
        ..superblock()
    }
}

#[test]
fn a_re_encryption_under_way_is_refused() {
    let mut raw = [0; BLOCK];
    raw[RE_ENCRYPTION] = 5;
    later().encode(&mut raw, &TAG_KEY);
    assert_eq!(Superblock::decode(&raw, &TAG_KEY), Err(Refused::Corrupt));
}

#[test]
fn the_tag_of_the_superblock_is_its_last_bytes() {
    let mut raw = [0; BLOCK];
    superblock().encode(&mut raw, &TAG_KEY);
    assert_ne!(raw[BLOCK - TAG..], [0; TAG]);
    assert_eq!(tag_in(&raw)[..], raw[BLOCK - TAG..]);
}

#[test]
fn what_a_later_release_keeps_in_reserved_bytes_stays() {
    let reserved = [58, 63, 225, 479, 488, 551, 552, 4063];
    let mut raw = [0; BLOCK];
    for at in reserved {
        raw[at] = 0x55;
    }
    later().encode(&mut raw, &TAG_KEY);
    assert_eq!(Superblock::decode(&raw, &TAG_KEY), Ok(later()));
    assert!(reserved.iter().all(|at| raw[*at] == 0x55));
}
