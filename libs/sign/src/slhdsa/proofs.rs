//! The chain lengths, FORS leaves and hypertree tree and leaf that SLH-DSA
//! verification derives from any digest, which an attacker's signature
//! chooses, fall within FIPS 205's ranges: no step underflows, no checksum
//! or position is truncated, and the top layer's tree is 0.

use super::{
    DIGEST, FORS_DIGEST, FORS_HEIGHT, LAYERS, MESSAGE_CHAINS, Node, TREE_HEIGHT, W, chain_lengths,
    fors_leaves, layer_above, tree_and_leaf,
};

/// Every chain walks fewer than `W` steps, so `W - 1 - steps` never wraps,
/// and the lengths are FIPS 205's for any message: its nibbles, high one
/// first, then the checksum, which fits the 16 bits it is encoded in.
#[kani::proof]
#[kani::unwind(52)]
fn chains_stay_inside_their_length() {
    let message: Node = kani::any();
    let lengths = chain_lengths(&message);
    let mut checksum: u32 = 0;
    for (at, length) in lengths.into_iter().take(MESSAGE_CHAINS).enumerate() {
        let shift = if at % 2 == 0 { 4 } else { 0 };
        let digit = usize::from((message[at / 2] >> shift) & 15);
        assert_eq!(digit, length);
        checksum += (W - 1 - digit) as u32;
    }
    let checksum = checksum << 4;
    assert!(checksum <= u32::from(u16::MAX));
    let digits = [checksum >> 12, (checksum >> 8) & 15, (checksum >> 4) & 15];
    for (digit, length) in digits.into_iter().zip(&lengths[MESSAGE_CHAINS..]) {
        assert_eq!(digit as usize, *length);
    }
    assert!(lengths.iter().all(|&length| length < W));
}

/// Each FORS leaf is read inside the FORS digest, and its position across
/// all trees fits a `u32`.
#[kani::proof]
#[kani::unwind(18)]
fn fors_leaves_stay_inside_their_tree() {
    let digest: [u8; FORS_DIGEST] = kani::any();
    for (tree, leaf) in fors_leaves(&digest).enumerate() {
        assert!(((tree as u64) << FORS_HEIGHT) + u64::from(leaf) <= u64::from(u32::MAX));
    }
}

/// The leaf the digest names, and the leaf of every layer above it, stays
/// inside an XMSS tree, and the tree index is used up by the top layer.
#[kani::proof]
#[kani::unwind(9)]
fn hypertree_indices_stay_inside_their_tree() {
    let digest: [u8; DIGEST] = kani::any();
    let (mut tree, mut leaf) = tree_and_leaf(&digest);
    for layer in 0..LAYERS {
        assert!(leaf < 1 << TREE_HEIGHT);
        assert!(layer + 1 < LAYERS || tree == 0);
        (tree, leaf) = layer_above(tree);
    }
}
