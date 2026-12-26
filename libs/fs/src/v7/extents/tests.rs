#![expect(clippy::arithmetic_side_effects, reason = "small places and counts")]

extern crate std;

use std::vec;

use super::super::groups::{GROUP, Journal};
use super::*;

const BLOCKS: u64 = 4 * GROUP;
const OWNER: Owner = Owner {
    inode: 0x0102,
    generation: 0x0304,
};

fn space() -> Space {
    Space::new(BLOCKS, Journal::for_volume(BLOCKS)).unwrap()
}

fn extent(logical: u64) -> Extent {
    Extent {
        logical,
        physical: 2000 + logical,
        len: 2,
        unwritten: false,
    }
}

fn extents(count: usize) -> Node {
    Node::Extents((0..count as u64).map(|at| extent(at * 2)).collect())
}

fn inner(count: usize) -> Node {
    let below = |at| Below {
        logical: at * 9,
        block: 2000 + at,
    };
    Node::Inner(3, (0..count as u64).map(below).collect())
}

fn decode(raw: &Block) -> Result<Node, Refused> {
    Node::decode(raw, OWNER, space(), Reserved::Zero)
}

#[test]
fn the_bytes_are_where_the_document_says() {
    let raw = *extents(2).encode(OWNER).unwrap();
    let mut header = [0; 32];
    (header[2], header[8], header[9]) = (2, 2, 1);
    (header[16], header[17]) = (4, 3);
    assert_eq!(raw[..32], header);
    assert_eq!(raw[32..64], extent(0).encode());
    assert_eq!(raw[64..96], extent(2).encode());
    assert!(raw[96..].iter().all(|byte| *byte == 0));
    let raw = *inner(2).encode(OWNER).unwrap();
    header[0] = 3;
    assert_eq!(raw[..32], header);
    assert_eq!((raw[48], raw[56], raw[57]), (9, 0xd1, 7));
    assert_eq!((inner(2).level(), extents(2).level()), (3, 0));
}

#[test]
fn a_block_holds_as_many_as_the_document_says() {
    assert_eq!((PER_LEAF, PER_INNER), (127, 254));
    for (node, more) in [
        (extents(PER_LEAF), extents(PER_LEAF + 1)),
        (inner(PER_INNER), inner(PER_INNER + 1)),
    ] {
        assert_eq!(decode(&node.encode(OWNER).unwrap()), Ok(node));
        assert_eq!(more.encode(OWNER), None);
    }
    assert_eq!(extents(0).encode(OWNER), None);
    assert_eq!(inner(0).encode(OWNER), None);
}

#[test]
fn extreme_a_block_past_max_level_or_its_room_is_refused() {
    let raw = *extents(2).encode(OWNER).unwrap();
    let pairs = *inner(2).encode(OWNER).unwrap();
    for (level, right) in [
        (1, true),
        (MAX_LEVEL, true),
        (MAX_LEVEL + 1, false),
        (255, false),
    ] {
        let mut raw = pairs;
        raw[0] = level;
        assert_eq!(decode(&raw).is_ok(), right, "{level}");
    }
    for count in [0, 1, 3, 128, 1280, u16::MAX] {
        for mut raw in [raw, pairs] {
            raw[2..4].copy_from_slice(&count.to_le_bytes());
            assert_eq!(decode(&raw), Err(Refused::Corrupt), "{count}");
        }
    }
}

#[test]
fn a_block_of_another_file_is_refused() {
    let raw = *extents(2).encode(OWNER).unwrap();
    for owner in [
        Owner { inode: 1, ..OWNER },
        Owner {
            generation: 1,
            ..OWNER
        },
    ] {
        let read = Node::decode(&raw, owner, space(), Reserved::Zero);
        assert_eq!(read, Err(Refused::Corrupt));
    }
}

#[test]
fn reserved_bytes_are_refused_unless_a_feature_may_use_them() {
    for at in [1, 4, 7, 24, 31] {
        let mut raw = *extents(2).encode(OWNER).unwrap();
        raw[at] = 1;
        assert_eq!(decode(&raw), Err(Refused::Corrupt), "{at}");
        let read = Node::decode(&raw, OWNER, space(), Reserved::Any);
        assert_eq!(read, Ok(extents(2)), "{at}");
    }
}

#[test]
fn entries_out_of_order_or_place_are_refused() {
    let below = |logical, block| Below { logical, block };
    for node in [
        Node::Extents(vec![extent(2), extent(0)]),
        Node::Extents(vec![extent(2), extent(3)]),
        Node::Extents(vec![extent(MAX_FILE_BLOCKS)]),
        Node::Inner(1, vec![below(5, 2000), below(5, 2001)]),
        Node::Inner(1, vec![below(5, 2000), below(4, 2001)]),
        Node::Inner(1, vec![below(5, 135)]),
        Node::Inner(1, vec![below(5, 1000)]),
        Node::Inner(1, vec![below(MAX_FILE_BLOCKS, 2000)]),
        Node::Inner(1, vec![below(5, BLOCKS + 200)]),
    ] {
        assert_eq!(decode(&node.encode(OWNER).unwrap()), Err(Refused::Corrupt));
    }
}
