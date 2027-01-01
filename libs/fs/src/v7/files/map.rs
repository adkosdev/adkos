//! Where the content of a file is: its extents, in the inode while they fit
//! there and in a tree of blocks after.
//!
//! Attack: `fuzz fs_v7_files`,
//! `libs/fs/src/v7/files/props.rs::a_file_map_is_what_was_put_in_it`

use alloc::vec::Vec;
use core::ops::Range;

use super::super::extents::{Below, MAX_LEVEL, Node, Owner, PER_INNER, PER_LEAF};
use super::super::groups::GROUP;
use super::super::inode::{Extent, INLINE, Inode, MAX_FILE_BLOCKS};
use super::super::volume::{Device, Error};
use super::super::{Refused, zeros};
use super::Files;
use super::record::Growth;
use super::space::Run;

const CORRUPT: Error = Error::Refused(Refused::Corrupt);
const WHOLE: Range<u64> = 0..MAX_FILE_BLOCKS;

/// What a file has from one of its blocks on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Spot {
    /// The extent that holds the block.
    Extent(Extent),
    /// Nothing until this block at least.
    Hole(u64),
}

/// A block of an extent tree, and what is above it says of it.
struct Place {
    block: u64,
    /// The part of the file it is for.
    bounds: Range<u64>,
    /// Its level, unless it is the top one.
    level: Option<u8>,
}

impl Place {
    const fn top(inode: &Inode) -> Self {
        Self {
            block: inode.extent_tree,
            bounds: WHOLE,
            level: None,
        }
    }
}

impl<D: Device> Files<D> {
    /// What the file `inode` has at its block `logical`.
    pub(super) fn find(&mut self, inode: &Inode, logical: u64) -> Result<Spot, Error> {
        if inode.extent_tree == 0 {
            let extents = inode.extents.iter().flatten();
            return Ok(find_in(extents, logical, MAX_FILE_BLOCKS));
        }
        let (place, extents) = self.leaf_for(inode, logical)?;
        Ok(find_in(extents.iter(), logical, place.bounds.end))
    }

    /// Adds `extent`, whose part of the file is a hole. It is cut where a block
    /// of the tree ends, since each one holds what is inside its bounds.
    pub(super) fn add_extent(
        &mut self,
        owner: Owner,
        inode: &mut Inode,
        extent: Extent,
    ) -> Result<(), Error> {
        self.watch(owner, inode)?;
        if inode.extent_tree == 0 {
            self.record.grow(owner.inode);
            return self.add_inline(owner, inode, extent);
        }
        let mut at = extent.logical;
        while at != extent.logical_end() {
            let (place, _) = self.leaf_for(inode, at)?;
            let end = extent.logical_end().min(place.bounds.end);
            self.record.grow(owner.inode);
            self.add_in_leaf(inode, part(extent, at..end))?;
            at = end;
        }
        Ok(())
    }

    /// Remembers the extents that the file has before the first of them changes.
    pub(super) fn watch(&mut self, owner: Owner, inode: &Inode) -> Result<(), Error> {
        if self.record.growth(owner.inode).is_some() {
            return Ok(());
        }
        let levels = self.levels(inode)?;
        let inline = inode.extents.iter().flatten().count();
        self.record
            .start_growth(owner.inode, Growth::from(inline, levels));
        Ok(())
    }

    /// The levels of the tree of extents of a file, if it has one.
    pub(super) fn levels(&mut self, inode: &Inode) -> Result<Option<u8>, Error> {
        if inode.extent_tree == 0 {
            return Ok(None);
        }
        let top = self.read_node(inode.tree_owner, &Place::top(inode))?;
        Ok(Some(top.level().saturating_add(1)))
    }

    /// Adds `extent` to a file without a tree, or makes its tree when it is one
    /// too many.
    fn add_inline(&mut self, owner: Owner, inode: &mut Inode, extent: Extent) -> Result<(), Error> {
        let mut extents: Vec<Extent> = inode.extents.iter().flatten().copied().collect();
        insert_in(&mut extents, extent)?;
        if let Some(places) = inline(&extents) {
            inode.extents = places;
        } else {
            inode.tree_owner = owner;
            inode.extent_tree = self.new_node(owner, extent.physical, &Node::Extents(extents))?;
            inode.extents = [None; INLINE];
        }
        Ok(())
    }

    /// Adds `extent`, which is inside the bounds of one leaf, to the tree.
    fn add_in_leaf(&mut self, inode: &mut Inode, extent: Extent) -> Result<(), Error> {
        let top = Place::top(inode);
        let Some((level, next)) = self.insert_below(inode.tree_owner, &top, extent)? else {
            return Ok(());
        };
        let first = Below {
            logical: 0,
            block: inode.extent_tree,
        };
        let level = level.checked_add(1).filter(|level| *level <= MAX_LEVEL);
        let node = Node::Inner(level.ok_or(Error::Full)?, [first, next].into());
        inode.extent_tree = self.new_node(inode.tree_owner, next.block, &node)?;
        Ok(())
    }

    /// Puts `kept`, a part of `extent`, in its place, without taking a block.
    pub(super) fn shorten_extent(
        &mut self,
        inode: &mut Inode,
        extent: Extent,
        kept: Extent,
    ) -> Result<(), Error> {
        if inode.extent_tree == 0 {
            let mut extents = inode.extents.iter_mut().flatten();
            *extents.find(|other| **other == extent).ok_or(CORRUPT)? = kept;
            return Ok(());
        }
        let (place, mut extents) = self.leaf_for(inode, extent.logical)?;
        *extents
            .iter_mut()
            .find(|other| **other == extent)
            .ok_or(CORRUPT)? = kept;
        self.write_node(inode.tree_owner, place.block, &Node::Extents(extents))
    }

    /// The block of extents for `logical` of a file with a tree, and what it
    /// holds.
    fn leaf_for(&mut self, inode: &Inode, logical: u64) -> Result<(Place, Vec<Extent>), Error> {
        let mut place = Place::top(inode);
        loop {
            match self.read_node(inode.tree_owner, &place)? {
                Node::Extents(extents) => return Ok((place, extents)),
                Node::Inner(level, below) => {
                    let at = child_for(&below, logical);
                    place = child(level, &below, at, &place.bounds)?;
                }
            }
        }
    }

    /// The last extent of a file.
    pub(super) fn last_extent(&mut self, inode: &Inode) -> Result<Option<Extent>, Error> {
        if inode.extent_tree == 0 {
            return Ok(inode.extents.iter().flatten().last().copied());
        }
        let (_, extents) = self.leaf_for(inode, MAX_FILE_BLOCKS)?;
        Ok(extents.last().copied())
    }

    /// Takes away the whole `extent`, which [`Files::find`] gave.
    pub(super) fn remove_extent(&mut self, inode: &mut Inode, extent: Extent) -> Result<(), Error> {
        if inode.extent_tree == 0 {
            let mut extents: Vec<Extent> = inode.extents.iter().flatten().copied().collect();
            remove_in(&mut extents, extent)?;
            inode.extents = inline(&extents).ok_or(CORRUPT)?;
            return Ok(());
        }
        if self.remove_below(inode.tree_owner, &Place::top(inode), extent)? {
            (inode.extent_tree, inode.tree_owner) = (0, Owner::default());
        }
        Ok(())
    }

    /// Adds `extent` under `place`. When its node is full it splits, and the
    /// answer is its level and the new node.
    fn insert_below(
        &mut self,
        owner: Owner,
        place: &Place,
        extent: Extent,
    ) -> Result<Option<(u8, Below)>, Error> {
        let mut node = self.read_node(owner, place)?;
        match &mut node {
            Node::Extents(extents) => insert_in(extents, extent)?,
            Node::Inner(level, below) => {
                let at = child_for(below, extent.logical);
                if let Some(first) = below.get_mut(at) {
                    first.logical = first.logical.min(extent.logical);
                }
                let child = child(*level, below, at, &place.bounds)?;
                if let Some((_, new)) = self.insert_below(owner, &child, extent)? {
                    below.insert(at.saturating_add(1), new);
                }
            }
        }
        let (lower, upper) = split(node);
        self.write_node(owner, place.block, &lower)?;
        let Some((logical, upper)) = upper else {
            return Ok(None);
        };
        let block = self.new_node(owner, place.block, &upper)?;
        Ok(Some((upper.level(), Below { logical, block })))
    }

    /// Takes `extent` away from under `place`, and frees its node when nothing
    /// is left in it, which the answer says.
    fn remove_below(&mut self, owner: Owner, place: &Place, extent: Extent) -> Result<bool, Error> {
        let mut node = self.read_node(owner, place)?;
        let is_empty = match &mut node {
            Node::Extents(extents) => {
                remove_in(extents, extent)?;
                extents.is_empty()
            }
            Node::Inner(level, below) => {
                let at = child_for(below, extent.logical);
                let child = child(*level, below, at, &place.bounds)?;
                if !self.remove_below(owner, &child, extent)? {
                    return Ok(false);
                }
                below.remove(at);
                below.is_empty()
            }
        };
        if is_empty {
            let first = place.block;
            self.release(Run { first, len: 1 })?;
        } else {
            self.write_node(owner, place.block, &node)?;
        }
        Ok(is_empty)
    }

    /// The node at `place`, refused when it does not belong there.
    fn read_node(&mut self, owner: Owner, place: &Place) -> Result<Node, Error> {
        let mut raw = zeros();
        self.volume.read(place.block, &mut raw)?;
        let superblock = self.volume.superblock()?;
        let (space, reserved) = (superblock.space, superblock.flags.reserved_elsewhere());
        let node = Node::decode(&raw, owner, space, reserved)?;
        let is_there = match &node {
            Node::Extents(extents) => {
                let first = extents.first().map(|extent| extent.logical);
                let end = extents.last().map(|extent| extent.logical_end());
                is_within(first, end, &place.bounds)
            }
            Node::Inner(_, below) => {
                let first = below.first().map(|below| below.logical);
                let end = below.last().map(|below| below.logical.saturating_add(1));
                is_within(first, end, &place.bounds)
            }
        };
        let is_level = place.level.is_none() || place.level == Some(node.level());
        if is_there && is_level {
            Ok(node)
        } else {
            Err(CORRUPT)
        }
    }

    pub(super) fn write_node(
        &mut self,
        owner: Owner,
        block: u64,
        node: &Node,
    ) -> Result<(), Error> {
        let raw = node.encode(owner).ok_or(CORRUPT)?;
        self.volume.put(block, &raw)
    }

    /// Writes `node` in a free block, near the block `near`.
    fn new_node(&mut self, owner: Owner, near: u64, node: &Node) -> Result<u64, Error> {
        let block = self.allocate(near, 1)?.first;
        self.write_node(owner, block, node)?;
        Ok(block)
    }
}

/// Whether a node that starts at `first` and ends at `end` fits in `bounds`.
fn is_within(first: Option<u64>, end: Option<u64>, bounds: &Range<u64>) -> bool {
    matches!((first, end), (Some(first), Some(end)) if bounds.start <= first && end <= bounds.end)
}

/// The place in `below` of the child for `logical`: the last one that starts
/// at or before it, or the first.
fn child_for(below: &[Below], logical: u64) -> usize {
    let after = below.partition_point(|below| below.logical <= logical);
    after.saturating_sub(1)
}

/// The child at `at` in a node of `level` for the part `bounds` of the file.
fn child(level: u8, below: &[Below], at: usize, bounds: &Range<u64>) -> Result<Place, Error> {
    let this = below.get(at).ok_or(CORRUPT)?;
    let next = below.get(at.saturating_add(1));
    Ok(Place {
        block: this.block,
        bounds: this.logical..next.map_or(bounds.end, |next| next.logical),
        level: Some(level.checked_sub(1).ok_or(CORRUPT)?),
    })
}

/// What `extents` have at `logical`, when nothing else is before `end`.
fn find_in<'a>(extents: impl Iterator<Item = &'a Extent>, logical: u64, end: u64) -> Spot {
    let mut extents = extents.skip_while(|extent| extent.logical_end() <= logical);
    match extents.next() {
        Some(extent) if extent.logical <= logical => Spot::Extent(*extent),
        Some(extent) => Spot::Hole(extent.logical),
        None => Spot::Hole(end),
    }
}

/// Adds `extent` in its place, joined to the ones beside it where they follow
/// each other on the disk too.
fn insert_in(extents: &mut Vec<Extent>, extent: Extent) -> Result<(), Error> {
    let place = extents.binary_search_by_key(&extent.logical, |other| other.logical);
    let Err(at) = place else {
        return Err(CORRUPT);
    };
    let before = at.checked_sub(1).and_then(|before| extents.get(before));
    let after = extents.get(at);
    if before.is_some_and(|before| before.logical_end() > extent.logical)
        || after.is_some_and(|after| extent.logical_end() > after.logical)
    {
        return Err(CORRUPT);
    }
    let mut joined = extent;
    let mut replaced = at..at;
    if let Some(both) = before.and_then(|before| join(*before, joined)) {
        joined = both;
        replaced.start = at.saturating_sub(1);
    }
    if let Some(both) = after.and_then(|after| join(joined, *after)) {
        joined = both;
        replaced.end = at.saturating_add(1);
    }
    extents.splice(replaced, [joined]);
    Ok(())
}

/// `one` and `next` as a single extent, when they may be one.
fn join(one: Extent, next: Extent) -> Option<Extent> {
    let follow = one.logical_end() == next.logical
        && one.physical_end() == next.physical
        && !next.physical.is_multiple_of(GROUP)
        && one.unwritten == next.unwritten;
    let len = one.len.checked_add(next.len)?;
    follow.then_some(Extent { len, ..one })
}

fn remove_in(extents: &mut Vec<Extent>, extent: Extent) -> Result<(), Error> {
    let at = extents.iter().position(|other| *other == extent);
    extents.remove(at.ok_or(CORRUPT)?);
    Ok(())
}

/// The extents as an inode holds them, or `None` when they are too many.
fn inline(extents: &[Extent]) -> Option<[Option<Extent>; INLINE]> {
    let mut places = [None; INLINE];
    for (place, extent) in places.get_mut(..extents.len())?.iter_mut().zip(extents) {
        *place = Some(*extent);
    }
    Some(places)
}

/// The part of `extent` that is in `range` of the file, inside it.
pub(super) fn part(extent: Extent, range: Range<u64>) -> Extent {
    let before = range.start.saturating_sub(extent.logical);
    Extent {
        logical: range.start,
        physical: extent.physical.saturating_add(before),
        len: u32::try_from(range.end.saturating_sub(range.start)).unwrap_or(extent.len),
        ..extent
    }
}

/// What fits of `node` in its block, and the rest with its first logical block.
fn split(node: Node) -> (Node, Option<(u64, Node)>) {
    match node {
        Node::Extents(mut lower) => {
            let upper = split_off(&mut lower, PER_LEAF);
            let first = upper.first().map(|extent| extent.logical);
            let upper = first.map(|first| (first, Node::Extents(upper)));
            (Node::Extents(lower), upper)
        }
        Node::Inner(level, mut lower) => {
            let upper = split_off(&mut lower, PER_INNER);
            let first = upper.first().map(|below| below.logical);
            let upper = first.map(|first| (first, Node::Inner(level, upper)));
            (Node::Inner(level, lower), upper)
        }
    }
}

/// The upper half of `entries` when they are more than `most`.
fn split_off<T>(entries: &mut Vec<T>, most: usize) -> Vec<T> {
    if entries.len() > most {
        entries.split_off(entries.len().div_ceil(2))
    } else {
        Vec::new()
    }
}
