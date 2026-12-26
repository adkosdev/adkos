//! Tree nodes already checked, so that a block near another one is read
//! without reading its whole way to the superblock again.
//!
//! Attack: `fuzz fs_v7_volume`

use alloc::boxed::Box;
use alloc::vec::Vec;

use super::super::Block;
use super::super::groups::GROUP;

/// The nodes kept at most: 1 MiB.
const KEPT: u64 = 256;
/// Keeps the same node of groups that follow each other in different places.
const SPREAD: u64 = 131;

pub(super) struct Checked(Vec<Option<(u64, Box<Block>)>>);

impl Checked {
    pub(super) fn new() -> Self {
        Self((0..KEPT).map(|_| None).collect())
    }

    pub(super) fn get(&self, node: u64) -> Option<&Block> {
        let (kept, content) = self.0.get(place(node))?.as_ref()?;
        (*kept == node).then_some(content)
    }

    /// Keeps `node` in place of another one.
    pub(super) fn keep(&mut self, node: u64, content: Box<Block>) {
        if let Some(kept) = self.0.get_mut(place(node)) {
            *kept = Some((node, content));
        }
    }

    pub(super) fn forget(&mut self) {
        self.0.fill(None);
    }
}

fn place(node: u64) -> usize {
    let spread = (node / GROUP).wrapping_mul(SPREAD).wrapping_add(node);
    (spread % KEPT) as usize
}
