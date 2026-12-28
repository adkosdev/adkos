//! What format 7 keeps on the disk, as whoever can write it may leave it:
//! the fuzzer's bytes are read as each structure, and as a superblock under a
//! genuine tag. The readers must not panic, and what they take from a volume
//! this release may write is written back as the same bytes.
#![no_main]

use adkos_fs::v7::directory::{self, Content, LEAF_BYTES, Naming, Prefix, places};
use adkos_fs::v7::extents::{self, Owner};
use adkos_fs::v7::groups::{Journal, Space};
use adkos_fs::v7::inode::{EXTENT, Extent, INODE, Inode};
use adkos_fs::v7::log;
use adkos_fs::v7::superblock::{Access, Flags, Superblock};
use adkos_fs::v7::{BLOCK, Block, KEY, Reserved};
use libfuzzer_sys::fuzz_target;

const TAG_KEY: [u8; KEY] = [7; KEY];
const BLOCKS: u64 = 1 << 20;
const BOTH: [Reserved; 2] = [Reserved::Zero, Reserved::Any];
/// Volumes without features, and with an unknown one of each set this release
/// may still read.
const FLAGS: [Flags; 3] = [flags(0, 0), flags(1, 0), flags(0, 1)];

const fn flags(compat: u64, ro_compat: u64) -> Flags {
    Flags {
        compat,
        ro_compat,
        incompat: 0,
    }
}

fn space() -> Space {
    Space::new(BLOCKS, Journal::for_volume(BLOCKS)).unwrap()
}

/// Spreads names by their first bytes, so the fuzzer can choose where.
fn hash(name: &[u8]) -> u64 {
    let bytes = name.iter().chain(&[0; 8]).take(8);
    bytes.fold(0, |hash, byte| hash << 8 | u64::from(*byte))
}

fn check_extent(extent: Extent) {
    assert!(extent.len > 0 && extent.logical < extent.logical_end());
    assert!(space().holds_data(extent.physical, extent.len.into()));
}

fn check_inode(raw: &[u8; INODE]) {
    for flags in FLAGS {
        let Ok(inode) = Inode::decode(raw, space(), flags) else {
            continue;
        };
        for extent in inode.extents.into_iter().flatten() {
            check_extent(extent);
        }
        let mut again = *raw;
        inode.encode(&mut again);
        assert_eq!(Inode::decode(&again, space(), flags), Ok(inode));
        assert!(flags.access() == Ok(Access::Read) || again == *raw);
    }
}

fn check_extents(raw: &Block, owner: Owner) {
    for reserved in BOTH {
        let Ok(node) = extents::Node::decode(raw, owner, space(), reserved) else {
            continue;
        };
        if let extents::Node::Extents(extents) = &node {
            for extent in extents {
                check_extent(*extent);
            }
        }
        let again = *node.encode(owner).unwrap();
        assert!(reserved == Reserved::Any || again == *raw);
        let read = extents::Node::decode(&again, owner, space(), reserved);
        assert_eq!(read, Ok(node));
    }
}

fn check_directory(raw: &Block, naming: Naming) {
    for reserved in BOTH {
        let Ok(node) = directory::Node::decode(raw, naming, reserved, hash) else {
            continue;
        };
        let again = *node.encode().unwrap();
        assert!(reserved == Reserved::Any || again == *raw);
        let read = directory::Node::decode(&again, naming, reserved, hash);
        assert_eq!(read.as_ref(), Ok(&node));
        check_split(node, naming, word(raw, 8));
    }
}

/// Splits a leaf whose shared bits are `bits`: each half hangs from the inner
/// node above, and every name is found through it.
fn check_split(node: directory::Node, naming: Naming, bits: u64) {
    let above = Prefix::of(bits, node.prefix.len() / 8 * 8);
    let Content::Leaf(entries) = &node.content else {
        return;
    };
    let count = entries.len();
    let room = LEAF_BYTES
        - entries
            .iter()
            .map(|entry| entry.stored_len())
            .sum::<usize>();
    assert!(node.has_room(room) && !node.has_room(room + 1));
    let Some(halves) = node.split(hash) else {
        return;
    };
    let mut found = 0;
    for half in halves {
        let places = places(above, half.prefix).unwrap();
        let raw = half.encode().unwrap();
        assert_eq!(
            directory::Node::decode(&raw, naming, Reserved::Zero, hash).as_ref(),
            Ok(&half)
        );
        if let Content::Leaf(entries) = half.content {
            for entry in &entries {
                assert!(places.contains(&Prefix::place(hash(&entry.name), above.len())));
            }
            found += entries.len();
        }
    }
    assert_eq!(found, count);
}

/// Reads `raw` with the tag it has, which cannot be genuine, and with the
/// genuine one.
fn check_superblock(mut raw: Block) {
    assert!(Superblock::decode(&raw, &TAG_KEY).is_err());
    let (signed, tag) = raw.split_last_chunk_mut().unwrap();
    adkos_crypto::blake2b_keyed(tag, &TAG_KEY, &[signed]);
    let Ok(superblock) = Superblock::decode(&raw, &TAG_KEY) else {
        return;
    };
    let mut again = raw;
    superblock.encode(&mut again, &TAG_KEY);
    assert_eq!(Superblock::decode(&again, &TAG_KEY), Ok(superblock));
    assert!(superblock.flags.access() == Ok(Access::Read) || again == raw);
}

/// Reads `raw` as a block of the log, whose entries are written back the same.
fn check_log(raw: &Block) {
    for reserved in BOTH {
        let Ok(entries) = log::decode(raw, space(), reserved) else {
            continue;
        };
        let mut again = Vec::new();
        for entry in &entries {
            entry.encode(&mut again);
        }
        let used = &raw[BLOCK - log::LOG_BYTES..][..again.len()];
        assert!(reserved == Reserved::Any || used == again);
        let mut other = *raw;
        other[BLOCK - log::LOG_BYTES..][..again.len()].copy_from_slice(&again);
        assert_eq!(log::decode(&other, space(), reserved), Ok(entries));
    }
}

fn word(raw: &Block, at: usize) -> u64 {
    u64::from_le_bytes(padded(&raw[at..]))
}

/// The fuzzer's bytes with zeros behind them.
fn padded<const LEN: usize>(data: &[u8]) -> [u8; LEN] {
    let mut raw = [0; LEN];
    let len = data.len().min(LEN);
    raw[..len].copy_from_slice(&data[..len]);
    raw
}

fuzz_target!(|data: &[u8]| {
    let raw: Block = padded(data);
    check_directory(&raw, Naming::Clear);
    check_directory(&raw, Naming::Encrypted);
    check_log(&raw);
    check_superblock(raw);
    check_inode(&padded(data));
    let (inode, generation) = (word(&raw, 8), word(&raw, 16));
    check_extents(&raw, Owner { inode, generation });
    if let Ok(extent) = Extent::decode(&padded::<EXTENT>(data), space(), Reserved::Zero) {
        check_extent(extent);
        assert_eq!(extent.encode(), padded::<EXTENT>(data));
    }
});
