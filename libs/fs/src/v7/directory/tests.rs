#![expect(clippy::arithmetic_side_effects, reason = "places in one block")]

extern crate std;

use std::string::String;
use std::vec::Vec;

use super::*;

/// The first eight bytes of a name, so a test chooses where each one goes.
fn hash(name: &[u8]) -> u64 {
    let bytes = name.iter().chain(&[0; 8]).take(8);
    bytes.fold(0, |hash, byte| hash << 8 | u64::from(*byte))
}

fn entry(name: &str) -> Entry {
    Entry {
        inode: 0x0102,
        name: name.as_bytes().into(),
    }
}

fn leaf(prefix: Prefix, names: &[&str]) -> Node {
    Node {
        prefix,
        content: Content::Leaf(names.iter().map(|name| entry(name)).collect()),
    }
}

fn inner(prefix: Prefix) -> Node {
    let children = Box::new(core::array::from_fn(|at| at as u64 + 1));
    Node {
        prefix,
        content: Content::Inner(children),
    }
}

fn decode(raw: &Block) -> Result<Node, Refused> {
    Node::decode(raw, Naming::Clear, Reserved::Zero, hash)
}

/// The bits that names starting with `a` share: 0x61.
fn a(len: u8) -> Prefix {
    Prefix::of(hash(b"a"), len)
}

#[test]
fn the_bytes_are_where_the_document_says() {
    let node = leaf(a(4), &["ab", "c"]);
    let raw = *node.encode().unwrap();
    assert_eq!(raw[..8], [1, 4, 23, 0, 0, 0, 0, 0]);
    assert_eq!(raw[8..16], [0, 0, 0, 0, 0, 0, 0, 0x60]);
    assert_eq!(raw[16..28], [2, 1, 0, 0, 0, 0, 0, 0, 2, 0, b'a', b'b']);
    assert_eq!(raw[28..39], [2, 1, 0, 0, 0, 0, 0, 0, 1, 0, b'c']);
    assert!(raw[39..].iter().all(|byte| *byte == 0));
    assert_eq!(decode(&raw), Ok(node));
    let node = inner(a(8));
    let raw = *node.encode().unwrap();
    assert_eq!(raw[..8], [2, 8, 0, 0, 0, 0, 0, 0]);
    assert_eq!((raw[15], raw[16], raw[24]), (0x61, 1, 2));
    assert_eq!((raw[16 + 255 * 8], raw[16 + 255 * 8 + 1]), (0, 1));
    assert!(raw[16 + 256 * 8..].iter().all(|byte| *byte == 0));
    assert_eq!(decode(&raw), Ok(node));
}

#[test]
fn a_prefix_is_the_highest_bits_of_a_hash() {
    let hash = 0xf123_4567_89ab_cdef;
    for (len, bits) in [
        (0, 0),
        (1, 1 << 63),
        (4, 0xf << 60),
        (63, hash - 1),
        (64, hash),
    ] {
        let prefix = Prefix::of(hash, len);
        assert_eq!((prefix.len(), prefix.bits), (len, bits));
        assert_eq!(prefix.is_empty(), len == 0);
        assert!(prefix.leads(hash));
        assert_eq!(prefix.leads(!hash), len == 0);
    }
    assert_eq!(Prefix::of(hash, 65), Prefix::of(hash, 64));
    assert_eq!(Prefix::place(hash, 0), 0xf1);
    assert_eq!(Prefix::place(hash, 56), 0xef);
}

#[test]
fn a_leaf_has_the_places_its_bits_lead_to() {
    let root = Prefix::default();
    assert_eq!(places(root, Prefix::of(0, 1)), Some(0..128));
    assert_eq!(places(root, Prefix::of(1 << 63, 1)), Some(128..256));
    assert_eq!(places(root, a(4)), Some(0x60..0x70));
    assert_eq!(places(root, a(8)), Some(0x61..0x62));
    assert_eq!(places(a(8), Prefix::of(hash(b"a\xff"), 10)), Some(192..256));
    for (above, leaf) in [
        (root, root),
        (root, a(9)),
        (a(8), a(8)),
        (a(8), a(4)),
        (a(8), Prefix::of(hash(b"b"), 9)),
    ] {
        assert_eq!(places(above, leaf), None, "{above:?} {leaf:?}");
    }
}

#[test]
fn a_node_that_breaks_a_rule_is_refused() {
    let right = *leaf(a(4), &["ab", "c"]).encode().unwrap();
    let table = *inner(a(8)).encode().unwrap();
    for (raw, at, byte) in [
        (&right, 0, 0),
        (&right, 0, 3),
        (&right, 1, 65),
        (&right, 1, 2),
        (&right, 2, 22),
        (&right, 2, 24),
        (&right, 3, 16),
        (&right, 4, 1),
        (&right, 7, 1),
        (&right, 26, b'q'),
        (&right, 27, b'/'),
        (&right, 24, 14),
        (&right, 25, 1),
        (&right, 4095, 1),
        (&table, 1, 9),
        (&table, 1, 64),
        (&table, 2, 1),
        (&table, 16, 0),
        (&table, 16 + 256 * 8, 1),
        (&table, 4095, 1),
    ] {
        let mut raw = *raw;
        raw[at] = byte;
        assert_eq!(decode(&raw), Err(Refused::Corrupt), "{at} {byte}");
    }
    let twice = *leaf(a(4), &["ab", "c", "ab"]).encode().unwrap();
    assert_eq!(decode(&twice), Err(Refused::Corrupt));
    let mut nobody = right;
    nobody[16..18].fill(0);
    assert_eq!(decode(&nobody), Err(Refused::Corrupt));
    let mut later = table;
    (later[4], later[4095]) = (1, 1);
    assert_eq!(
        Node::decode(&later, Naming::Clear, Reserved::Any, hash),
        Ok(inner(a(8)))
    );
}

#[test]
fn a_full_leaf_splits_by_the_next_bit() {
    let node = leaf(a(4), &["ab", "hb", "c", "o"]);
    let [low, high] = node.split(hash).unwrap();
    assert_eq!(low, leaf(Prefix::of(0x60 << 56, 5), &["ab", "c"]));
    assert_eq!(high, leaf(Prefix::of(0x68 << 56, 5), &["hb", "o"]));
    assert_eq!(leaf(a(64), &["a"]).split(hash), None);
    assert!(leaf(a(63), &["a"]).split(hash).is_some());
    assert_eq!(inner(a(8)).split(hash), None);
}

#[test]
fn a_leaf_takes_entries_until_its_bytes_run_out() {
    let long: Vec<String> = (b'A'..=b'P')
        .map(|last| "a".repeat(244) + char::from(last).encode_utf8(&mut [0; 4]))
        .collect();
    let mut names: Vec<&str> = long.iter().map(String::as_str).collect();
    let full = leaf(a(8), &names);
    assert!(full.has_room(0) && !full.has_room(1));
    assert_eq!(decode(&full.encode().unwrap()), Ok(full));
    names[0] = "a";
    let room = leaf(a(8), &names);
    assert!(room.has_room(244) && !room.has_room(245));
    names[0] = &long[0];
    names.push("a");
    assert_eq!(leaf(a(8), &names).encode(), None);
    assert!(!inner(a(8)).has_room(0));
}

#[test]
fn the_rule_for_names_is_about_bytes() {
    for right in ["a", "...", " a b ", "ñ\u{a0}", "\u{301}"] {
        assert!(is_name(right.as_bytes()), "{right:?}");
    }
    for wrong in [
        "", ".", "..", "a/b", "\0", "\u{1f}", "\u{7f}", "\u{80}", "\u{9f}",
    ] {
        assert!(!is_name(wrong.as_bytes()), "{wrong:?}");
    }
    assert!(!is_name(b"\xff"));
}

#[test]
fn extreme_a_name_past_max_name_is_refused() {
    let name = |len: usize| -> String { "a".repeat(len) };
    assert!(is_name(name(MAX_NAME).as_bytes()));
    for len in [MAX_NAME + 1, MAX_NAME * 10, 1_000_000] {
        assert!(!is_name(name(len).as_bytes()), "{len}");
        let node = leaf(a(8), &[&name(len)]);
        assert!(node.encode().is_none_or(|raw| decode(&raw).is_err()));
    }
}
