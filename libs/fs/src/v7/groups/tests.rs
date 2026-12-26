extern crate std;

use std::collections::BTreeSet;
use std::vec::Vec;

use super::*;

/// The size of a volume of each depth, the smallest and the largest included.
const SIZES: [u64; 9] = [
    MIN_BLOCKS,
    GROUP,
    GROUP + MIN_BLOCKS,
    5 * GROUP,
    1 << 21,
    (1 << 21) + GROUP,
    1 << 28,
    1 << 42,
    MAX_BLOCKS,
];

#[test]
fn a_volume_leaves_out_a_short_last_group() {
    for (available, blocks) in [
        (0, None),
        (MIN_BLOCKS - 1, None),
        (MIN_BLOCKS, Some(MIN_BLOCKS)),
        (GROUP - 1, Some(GROUP - 1)),
        (GROUP + MIN_BLOCKS - 1, Some(GROUP)),
        (GROUP + MIN_BLOCKS, Some(GROUP + MIN_BLOCKS)),
    ] {
        assert_eq!(volume_blocks(available), blocks, "{available}");
    }
    assert!(!is_volume(0) && !is_volume(GROUP + 1) && is_volume(GROUP));
}

#[test]
fn extreme_a_volume_past_max_blocks_is_cut_to_it() {
    for available in [MAX_BLOCKS, MAX_BLOCKS + 1, MAX_BLOCKS * 10, u64::MAX] {
        assert_eq!(volume_blocks(available), Some(MAX_BLOCKS));
    }
    assert!(!is_volume(MAX_BLOCKS + GROUP) && !is_volume(u64::MAX));
}

#[test]
fn the_tree_has_the_fewest_levels_that_cover_the_volume() {
    let levels = SIZES.map(levels);
    assert_eq!(levels, [2, 2, 3, 3, 3, 4, 4, 6, 7]);
    for (blocks, levels) in SIZES.into_iter().zip(levels) {
        assert!(1_u128 << (7 * levels) >= u128::from(blocks));
    }
}

#[test]
fn extreme_a_tree_never_passes_max_levels() {
    for blocks in [MAX_BLOCKS, MAX_BLOCKS + 1, MAX_BLOCKS * 10, u64::MAX] {
        assert_eq!(levels(blocks), MAX_LEVELS);
    }
}

#[test]
fn a_tree_node_is_where_the_document_says() {
    for (level, block, node) in [
        (0, 0, 1),
        (0, 127, 1),
        (0, 128, 2),
        (0, GROUP - 1, 128),
        (0, GROUP, GROUP + 1),
        (1, GROUP - 1, 129),
        (1, GROUP, GROUP + 129),
        (2, 128 * GROUP - 1, 130),
        (2, 128 * GROUP, 128 * GROUP + 130),
        (3, (1 << 28) - 1, 131),
        (3, 1 << 28, (1 << 28) + 131),
        (4, 1 << 35, (1 << 35) + 132),
        (5, MAX_BLOCKS - 1, MAX_BLOCKS - (1 << 42) + 133),
        (6, MAX_BLOCKS - 1, 134),
    ] {
        assert_eq!(tree_node(level, block), node, "{level} {block}");
    }
    assert_eq!((bitmap(GROUP - 1), bitmap(GROUP)), (135, GROUP + 135));
    assert_eq!(bitmap_place(0), (0, 1));
    assert_eq!(bitmap_place(GROUP + 15), (1, 0x80));
    assert_eq!(bitmap_place(GROUP - 1), (2047, 0x80));
}

fn space(blocks: u64) -> Space {
    Space::new(blocks, Journal::for_volume(blocks)).unwrap()
}

#[test]
fn a_tag_is_where_the_document_says() {
    for (level, block, place) in [
        (0, 0, 0),
        (0, 127, 127),
        (0, 128 + 5, 5),
        (1, 128 * 3 + 5, 3),
        (1, GROUP + 128 * 3, 3),
        (2, GROUP * 9 + 128 * 3 + 5, 9),
        (6, MAX_BLOCKS - 1, 63),
    ] {
        assert_eq!(tag_place(level, block), place, "{level} {block}");
    }
}

/// The way from a block to the top node, as its nodes and the place in each.
fn way(block: u64, blocks: u64) -> Vec<(u64, usize)> {
    (0..levels(blocks))
        .map(|level| (tree_node(level, block), tag_place(level, block)))
        .collect()
}

#[test]
fn every_block_has_its_own_way_to_one_top_node() {
    for blocks in SIZES {
        let some = [0, 1, 127, 128, GROUP - 1, GROUP, blocks / 2, blocks - 1];
        let some: BTreeSet<u64> = some.into_iter().filter(|block| *block < blocks).collect();
        let ways: BTreeSet<_> = some.iter().map(|block| way(*block, blocks)).collect();
        assert_eq!(ways.len(), some.len());
        let tops: BTreeSet<_> = ways.iter().map(|way| way.last().unwrap().0).collect();
        assert_eq!(tops, BTreeSet::from([128 + u64::from(levels(blocks)) - 1]));
        for (node, _) in ways.iter().flatten() {
            assert!(*node < blocks && !space(blocks).holds_data(*node, 1));
        }
    }
}

#[test]
fn no_two_uses_share_a_block() {
    let blocks = 129 * GROUP;
    let groups = [0, 1, 127, 128].map(|group| group * GROUP);
    let mut used = BTreeSet::from([0]);
    let mut nodes = BTreeSet::new();
    for leaf in groups
        .into_iter()
        .flat_map(|first| (first..first + GROUP).step_by(128))
    {
        nodes.extend(way(leaf, blocks).into_iter().map(|(node, _)| node));
    }
    let count = nodes.len();
    used.extend(nodes);
    used.extend(groups.map(bitmap));
    used.extend(Journal::for_volume(blocks).blocks());
    assert_eq!(count, 4 * 128 + 4 + 2 + 1);
    assert_eq!(used.len(), 1 + count + 4 + 2048);
}

#[test]
fn data_stays_past_the_metadata_of_one_group_and_the_journal() {
    let blocks = 2 * GROUP;
    let free = space(blocks).journal().blocks().end;
    assert_eq!(free, 136 + 512);
    for (first, len, holds) in [
        (free, 1, true),
        (free - 1, 1, false),
        (136, 1, false),
        (free, GROUP - free, true),
        (free, GROUP - free + 1, false),
        (GROUP - 1, 2, false),
        (GROUP + 136, GROUP - 136, true),
        (GROUP + 135, 1, false),
        (GROUP, 1, false),
        (2 * GROUP + 136, 1, false),
        (free, 0, false),
        (u64::MAX, 1, false),
        (free, u64::MAX, false),
    ] {
        assert_eq!(space(blocks).holds_data(first, len), holds, "{first} {len}");
    }
    let small = space(MIN_BLOCKS);
    assert!(small.holds_data(281, 743) && !small.holds_data(281, 744));
}

#[test]
fn a_volume_is_never_smaller_than_its_journal_was_made_for() {
    let journal = Journal::for_volume(5 * GROUP);
    for (blocks, right) in [
        (5 * GROUP, true),
        (6 * GROUP, true),
        (4 * GROUP, false),
        (MIN_BLOCKS, false),
        (5 * GROUP + 1, false),
    ] {
        let space = Space::new(blocks, journal);
        assert_eq!(space.is_some(), right, "{blocks}");
        let read = space.map(|space| (space.blocks(), space.journal()));
        assert!(read.is_none_or(|read| read == (blocks, journal)));
    }
}

#[test]
fn a_new_journal_has_the_sizes_of_the_document() {
    for (blocks, slots, log) in [
        (MIN_BLOCKS, 128, 16),
        (145 * 64 + 63, 128, 16),
        (146 * 64, 129, 16),
        (513 * 64, 496, 16),
        (514 * 64, 496, 17),
        (2048 * 64, 496, 1551),
        (MAX_BLOCKS, 496, 1551),
    ] {
        let journal = Journal::for_volume(blocks);
        assert_eq!((journal.slots(), journal.log()), (slots, log), "{blocks}");
        assert_eq!(Journal::new(slots, log), Some(journal));
        assert_eq!(journal.first_slot(), 137);
        assert_eq!(journal.first_log(), 137 + u64::from(slots));
        let end = 137 + u64::from(slots + log);
        assert_eq!(journal.blocks(), 136..end);
    }
}

#[test]
fn extreme_a_journal_past_its_limits_is_no_journal() {
    for (slots, log) in [
        (127, 16),
        (128, 15),
        (128, 17),
        (495, 17),
        (MAX_SLOTS + 1, 16),
        (MAX_SLOTS * 10, 16),
        (u32::MAX, u32::MAX),
        (MAX_SLOTS, u32::try_from(MAX_JOURNAL).unwrap() - MAX_SLOTS),
        (MAX_SLOTS, u32::MAX),
    ] {
        assert_eq!(Journal::new(slots, log), None, "{slots} {log}");
    }
}
