#![expect(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    reason = "places in one inode"
)]

extern crate std;

use std::vec;
use std::vec::Vec;

use super::super::groups::{GROUP, Journal};
use super::*;

const BLOCKS: u64 = 4 * GROUP;
const COMPAT: Flags = Flags {
    compat: 1,
    ro_compat: 0,
    incompat: 0,
};

fn space() -> Space {
    Space::new(BLOCKS, Journal::for_volume(BLOCKS)).unwrap()
}

fn extent(logical: u64, physical: u64, len: u32) -> Extent {
    Extent {
        logical,
        physical,
        len,
        unwritten: false,
    }
}

/// An inode with a value of its own in each field.
fn file() -> Inode {
    Inode {
        kind: Kind::File,
        guest_executable: true,
        size: 0x0102_0304,
        generation: 2,
        created: 3,
        content_changed: 4,
        inode_changed: 5,
        next: 6,
        guest_attributes: (1200, 4097),
        extent_tree: 0,
        tree_owner: Owner::default(),
        extents: [Some(extent(0, 2000, 7)), Some(extent(7, 3000, 9))],
        key: core::array::from_fn(|at| {
            if (2..8).contains(&at) {
                0
            } else {
                at as u8 + 1
            }
        }),
    }
}

fn stored(inode: &Inode) -> [u8; INODE] {
    let mut raw = [0; INODE];
    inode.encode(&mut raw);
    raw
}

fn decode(raw: &[u8; INODE]) -> Result<Inode, Refused> {
    Inode::decode(raw, space(), Flags::default())
}

fn with(raw: &[u8; INODE], at: usize, bytes: &[u8]) -> [u8; INODE] {
    let mut raw = *raw;
    raw[at..at + bytes.len()].copy_from_slice(bytes);
    raw
}

#[test]
fn the_bytes_are_where_the_document_says() {
    let raw = stored(&file());
    assert_eq!(raw[..8], [1, 0, 1, 0, 0, 0, 0, 0]);
    let fields: Vec<u64> = (8..64).step_by(8).map(|at| number(&raw, at)).collect();
    assert_eq!(fields, vec![0x0102_0304, 2, 3, 4, 5, 6, 1200]);
    assert_eq!(number(&raw, 64), 4097);
    assert_eq!(number(&raw, 72), 0);
    let first: Vec<u64> = (80..112).step_by(8).map(|at| number(&raw, at)).collect();
    assert_eq!(first, vec![0, 2000, 7 | 7 << 32, 0]);
    assert_eq!((number(&raw, 112), number(&raw, 120)), (7, 3000));
    assert_eq!((raw[144], raw[145], raw[152], raw[231]), (1, 2, 9, 88));
    assert_eq!(raw[232..], [0; 24]);
    assert_eq!(decode(&raw), Ok(file()));
    let tree = Inode {
        extent_tree: 5000,
        tree_owner: Owner {
            inode: 7,
            generation: 8,
        },
        extents: [None; 2],
        ..file()
    };
    let raw = stored(&tree);
    assert_eq!(
        [72, 232, 240, 248].map(|at| number(&raw, at)),
        [5000, 7, 8, 0]
    );
    assert_eq!(decode(&raw), Ok(tree));
    for at in [232, 240] {
        assert_eq!(decode(&with(&raw, at, &[0])), Err(Refused::Corrupt));
        assert_eq!(
            decode(&with(&with(&raw, 16, &[0]), at, &[0])),
            Err(Refused::Corrupt)
        );
        let owned = with(&stored(&file()), at, &[1]);
        assert_eq!(decode(&owned), Err(Refused::Corrupt));
    }
}

fn number(raw: &[u8], at: usize) -> u64 {
    adkos_bytes::Fields::new(raw).u64_le(at).unwrap()
}

#[test]
fn each_kind_has_its_number() {
    for (code, kind) in [
        (1, Kind::File),
        (2, Kind::Directory),
        (3, Kind::Orphan),
        (4, Kind::GuestLink),
    ] {
        let size = 4096;
        let raw = stored(&Inode {
            kind,
            size,
            ..file()
        });
        assert_eq!((raw[0], decode(&raw).unwrap().kind), (code, kind));
    }
    assert_eq!(decode(&[0; INODE]), Ok(Inode::default()));
    assert_eq!(
        decode(&with(&stored(&file()), 0, &[5])),
        Err(Refused::Corrupt)
    );
}

#[test]
fn a_directory_is_whole_nodes() {
    for (size, right) in [
        (0, true),
        (4096, true),
        (5000, false),
        (MAX_FILE, true),
        (MAX_FILE + 4096, false),
    ] {
        let kind = Kind::Directory;
        let raw = stored(&Inode {
            kind,
            size,
            ..file()
        });
        assert_eq!(decode(&raw).is_ok(), right, "{size}");
    }
}

#[test]
fn extreme_a_link_past_max_guest_link_is_refused() {
    for (size, right) in [
        (MAX_GUEST_LINK, true),
        (MAX_GUEST_LINK + 1, false),
        (MAX_GUEST_LINK * 10, false),
        (u64::MAX, false),
    ] {
        let kind = Kind::GuestLink;
        let raw = stored(&Inode {
            kind,
            size,
            ..file()
        });
        assert_eq!(decode(&raw).is_ok(), right, "{size}");
    }
}

#[test]
fn a_file_without_a_key_has_zeros_for_it() {
    let key = [0; FILE_KEY];
    let none = Inode { key, ..file() };
    let raw = stored(&none);
    assert_eq!(decode(&raw), Ok(none));
    for at in [145, 152, 231] {
        assert_eq!(decode(&with(&raw, at, &[1])), Err(Refused::Corrupt), "{at}");
    }
}

#[test]
fn reserved_bytes_are_refused_or_left_as_they_were() {
    let raw = stored(&file());
    for at in [1, 3, 4, 7, 68, 71, 248, 255] {
        let changed = with(&raw, at, &[0x80]);
        assert_eq!(decode(&changed), Err(Refused::Corrupt), "{at}");
        assert_eq!(Inode::decode(&changed, space(), COMPAT), Ok(file()));
        let mut again = changed;
        file().encode(&mut again);
        assert_eq!(again, changed, "{at}");
    }
    for at in [146, 151] {
        assert_eq!(decode(&with(&raw, at, &[1])), Err(Refused::Corrupt), "{at}");
    }
    let mut runs = with(&raw, 2, &[0x03]);
    let plain = Inode {
        guest_executable: false,
        ..file()
    };
    plain.encode(&mut runs);
    assert_eq!(runs[2], 0x02);
}

#[test]
fn only_a_feature_that_forbids_writes_may_use_the_reserved_bytes_of_an_extent() {
    let ro_compat = Flags {
        ro_compat: 1,
        ..Flags::default()
    };
    for (at, byte) in [(104, 8), (106, 1), (107, 0x80), (138, 1)] {
        let changed = with(&stored(&file()), at, &[byte]);
        assert_eq!(decode(&changed), Err(Refused::Corrupt), "{at}");
        let read = Inode::decode(&changed, space(), COMPAT);
        assert_eq!(read, Err(Refused::Corrupt), "{at}");
        let read = Inode::decode(&changed, space(), ro_compat);
        assert_eq!(read, Ok(file()), "{at}");
    }
}

#[test]
fn a_free_inode_keeps_only_its_generation_and_place_in_the_list() {
    let free = Inode {
        generation: 9,
        next: 4,
        ..Inode::default()
    };
    assert_eq!(decode(&stored(&free)), Ok(free));
    let kept = Inode { size: 1, ..free };
    assert_eq!(decode(&stored(&kept)), Err(Refused::Corrupt));
}

#[test]
fn extents_in_the_inode_are_in_order_and_alone() {
    let (first, second) = (extent(0, 2000, 7), extent(6, 3000, 9));
    for (extents, tree, right) in [
        ([Some(first), None], 0, true),
        ([None, None], 0, true),
        ([None, Some(first)], 0, false),
        ([Some(first), Some(second)], 0, false),
        ([Some(second), Some(first)], 0, false),
        ([Some(first), None], 5000, false),
        ([None, None], 135, false),
        ([None, None], 1000, false),
        ([None, None], BLOCKS + 200, false),
    ] {
        let inode = Inode {
            extents,
            extent_tree: tree,
            ..file()
        };
        assert_eq!(decode(&stored(&inode)).is_ok(), right, "{extents:?} {tree}");
    }
}

#[test]
fn extreme_guest_attributes_past_their_limit_are_refused() {
    for (first, len, right) in [
        (0, 0, true),
        (0, 1, false),
        (2000, 0, false),
        (2000, 1, true),
        (2000, MAX_GUEST_ATTRIBUTES, true),
        (GROUP - 16, MAX_GUEST_ATTRIBUTES, true),
        (GROUP - 15, MAX_GUEST_ATTRIBUTES, false),
        (2000, MAX_GUEST_ATTRIBUTES + 1, false),
        (2000, MAX_GUEST_ATTRIBUTES * 10, false),
        (2000, u32::MAX, false),
    ] {
        let inode = Inode {
            guest_attributes: (first, len),
            ..file()
        };
        assert_eq!(decode(&stored(&inode)).is_ok(), right, "{first} {len}");
    }
}

#[test]
fn extreme_a_size_past_max_file_is_refused() {
    for (size, right) in [
        (MAX_FILE, true),
        (MAX_FILE + 1, false),
        (MAX_FILE * 10, false),
        (u64::MAX, false),
    ] {
        let inode = Inode { size, ..file() };
        assert_eq!(decode(&stored(&inode)).is_ok(), right, "{size}");
    }
}

#[test]
fn an_extent_is_what_the_document_says() {
    let unwritten = Extent {
        unwritten: true,
        ..extent(0x0102, 0x1304, 5)
    };
    let raw = unwritten.encode();
    let mut expected = [0; EXTENT];
    (expected[0], expected[1]) = (2, 1);
    (expected[8], expected[9]) = (4, 0x13);
    (expected[16], expected[20], expected[24]) = (5, 5, 1);
    assert_eq!(raw, expected);
    assert_eq!(Extent::decode(&raw, space(), Reserved::Zero), Ok(unwritten));
    assert_eq!(
        (unwritten.logical_end(), unwritten.physical_end()),
        (0x0107, 0x1309)
    );
}

#[test]
fn an_extent_that_breaks_a_rule_is_refused() {
    let raw = extent(0, 2000, 5).encode();
    for (at, byte) in [
        (7, 1),
        (9, 3),
        (15, 1),
        (16, 0),
        (20, 4),
        (24, 2),
        (24, 4),
        (24, 8),
        (25, 1),
        (26, 1),
        (27, 1),
        (28, 1),
        (31, 1),
    ] {
        let mut raw = raw;
        raw[at] = byte;
        let read = Extent::decode(&raw, space(), Reserved::Zero);
        assert_eq!(read, Err(Refused::Corrupt), "{at} {byte}");
    }
}

#[test]
fn extreme_an_extent_ends_at_max_file_blocks() {
    for (logical, right) in [
        (MAX_FILE_BLOCKS - 5, true),
        (MAX_FILE_BLOCKS - 4, false),
        (MAX_FILE_BLOCKS * 10, false),
        (u64::MAX, false),
    ] {
        let raw = extent(logical, 2000, 5).encode();
        let read = Extent::decode(&raw, space(), Reserved::Zero);
        assert_eq!(read.is_ok(), right, "{logical}");
    }
}
