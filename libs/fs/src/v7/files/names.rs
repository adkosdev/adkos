//! The names of a directory: nodes in its content that spread them by hash.
//!
//! Attack: `fuzz fs_v7_files`,
//! `libs/fs/src/v7/files/tree_props.rs::a_tree_is_what_was_done_to_it`

use alloc::boxed::Box;
use alloc::vec::Vec;

use adkos_bytes::le;

use super::super::directory::{Content, Entry, FANOUT, HASH_BITS, Node, Prefix, places};
use super::super::extents::Owner;
use super::super::inode::{Extent, Inode};
use super::super::volume::{Device, Error};
use super::super::{BLOCK, MAX_FILE, Refused, zeros};
use super::Files;
use super::map::Spot;
use crate::siphash::siphash;

const CORRUPT: Error = Error::Refused(Refused::Corrupt);
const BLOCK_BYTES: u64 = BLOCK as u64;

/// A node and its block in the directory.
struct Found {
    logical: u64,
    node: Node,
}

/// The leaf a name belongs in, and the inner node that leads to it.
struct Way {
    leaf: Found,
    above: Option<Found>,
}

impl<D: Device> Files<D> {
    /// The inode that `name` is for in the directory `inode`.
    pub(super) fn find_name(&mut self, inode: &Inode, name: &[u8]) -> Result<Option<u64>, Error> {
        if inode.size == 0 {
            return Ok(None);
        }
        let hash = self.hash(name)?;
        let way = self.way(inode, hash)?;
        let entry = entries(&way.leaf.node)
            .iter()
            .find(|entry| *entry.name == *name);
        Ok(entry.map(|entry| entry.inode))
    }

    /// Adds `name`, which the directory does not have, for the inode `number`.
    ///
    /// # Errors
    ///
    /// [`Error::Full`] when the names with the same hash fill a leaf.
    pub(super) fn add_name(
        &mut self,
        owner: Owner,
        inode: &mut Inode,
        name: &[u8],
        number: u64,
    ) -> Result<(), Error> {
        let entry = Entry {
            inode: number,
            name: name.into(),
        };
        let hash = self.hash(name)?;
        if inode.size == 0 {
            self.record.choose(1);
            self.new_name_node(owner, inode, &leaf(Prefix::default()))?;
        }
        for _ in 0..=HASH_BITS {
            let mut way = self.way(inode, hash)?;
            if way.leaf.node.has_room(entry.stored_len()) {
                if let Content::Leaf(entries) = &mut way.leaf.node.content {
                    entries.push(entry);
                }
                return self.write_name_node(inode, &way.leaf);
            }
            self.split(owner, inode, way)?;
        }
        Err(Error::Full)
    }

    /// Takes `name` away from the directory.
    pub(super) fn remove_name(&mut self, inode: &Inode, name: &[u8]) -> Result<(), Error> {
        let hash = self.hash(name)?;
        let mut leaf = self.way(inode, hash)?.leaf;
        if let Content::Leaf(entries) = &mut leaf.node.content {
            entries.retain(|entry| *entry.name != *name);
        }
        self.write_name_node(inode, &leaf)
    }

    /// Visits every entry of the directory until `visit` returns false: leaf by
    /// leaf in the order of the hash, and in a leaf as they were added. With
    /// `after`, those that come after that name, there or not, or from the first
    /// one if it is empty, in the order of their hash and then of their name,
    /// which no change of the directory moves.
    pub(super) fn each_name(
        &mut self,
        inode: &Inode,
        after: Option<&[u8]>,
        mut visit: impl FnMut(&Entry) -> bool,
    ) -> Result<(), Error> {
        if inode.size == 0 {
            return Ok(());
        }
        let after = match after {
            None => None,
            Some([]) => Some((0, &[][..])),
            Some(name) => Some((self.hash(name)?, name)),
        };
        self.each_below(inode, 0, None, after, &mut visit)?;
        Ok(())
    }

    /// Visits the entries of the node `logical` and of those below it, eight
    /// deep at most since each shares more bits, but reads no node that has
    /// only names before `after`. False once `visit` does.
    fn each_below(
        &mut self,
        inode: &Inode,
        logical: u64,
        above: Option<&Found>,
        after: Option<(u64, &[u8])>,
        visit: &mut impl FnMut(&Entry) -> bool,
    ) -> Result<bool, Error> {
        let found = self.read_name_node(inode, logical)?;
        if !hangs_from(&found, above) {
            return Err(CORRUPT);
        }
        let children = match (&found.node.content, after) {
            (Content::Leaf(entries), None) => return Ok(entries.iter().all(visit)),
            (Content::Leaf(entries), Some(after)) => {
                let key = self.name_key()?;
                let hashed = entries
                    .iter()
                    .map(|entry| (siphash(key, &entry.name), entry));
                let mut later: Vec<_> = hashed
                    .filter(|(hash, entry)| (*hash, &*entry.name) > after)
                    .collect();
                later.sort_unstable_by_key(|(hash, entry)| (*hash, &entry.name));
                return Ok(later.into_iter().all(|(_, entry)| visit(entry)));
            }
            (Content::Inner(children), _) => children,
        };
        let prefix = found.node.prefix;
        let first = match after {
            Some((hash, _)) if prefix.leads(hash) => Prefix::place(hash, prefix.len()),
            _ => 0,
        };
        let children = children.get(first..).unwrap_or_default();
        for child in children
            .chunk_by(|one, next| one == next)
            .filter_map(|same| same.first())
        {
            if !self.each_below(inode, *child, Some(&found), after, visit)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn hash(&mut self, name: &[u8]) -> Result<u64, Error> {
        Ok(siphash(self.name_key()?, name))
    }

    pub(super) fn name_key(&mut self) -> Result<[u64; 2], Error> {
        let key = self.volume.superblock()?.name_key;
        let (low, high) = key.split_first_chunk().ok_or(CORRUPT)?;
        let high = high.first_chunk().ok_or(CORRUPT)?;
        Ok([le::u64(*low), le::u64(*high)])
    }

    /// Goes from node 0 to the leaf for `hash`. Each node shares more bits than
    /// the one above it, so this ends.
    fn way(&mut self, inode: &Inode, hash: u64) -> Result<Way, Error> {
        let mut above: Option<Found> = None;
        let mut logical = 0;
        loop {
            let found = self.read_name_node(inode, logical)?;
            if !hangs_from(&found, above.as_ref()) {
                return Err(CORRUPT);
            }
            match &found.node.content {
                Content::Leaf(_) => return Ok(Way { leaf: found, above }),
                Content::Inner(children) => {
                    let place = Prefix::place(hash, found.node.prefix.len());
                    logical = *children.get(place).ok_or(CORRUPT)?;
                }
            }
            above = Some(found);
        }
    }

    /// Makes room in the full leaf of `way`: it splits by its next bit, and
    /// becomes an inner node when the one above has no places to tell the two
    /// halves apart.
    fn split(&mut self, owner: Owner, inode: &mut Inode, way: Way) -> Result<(), Error> {
        let Way { mut leaf, above } = way;
        let (key, prefix) = (self.name_key()?, leaf.node.prefix);
        let halves = leaf.node.split(|name| siphash(key, name));
        let [low, high] = halves.ok_or(Error::Full)?;
        let upper = high.prefix;
        self.record.choose(2);
        let second = self.new_name_node(owner, inode, &high)?;
        let has_places = !prefix.len().is_multiple_of(8);
        let mut inner = if let (true, Some(above)) = (has_places, above) {
            leaf.node = low;
            self.write_name_node(inode, &leaf)?;
            above
        } else {
            let first = self.new_name_node(owner, inode, &low)?;
            let content = Content::Inner(Box::new([first; FANOUT]));
            Found {
                logical: leaf.logical,
                node: Node { prefix, content },
            }
        };
        let taken = places(inner.node.prefix, upper).ok_or(CORRUPT)?;
        if let Content::Inner(children) = &mut inner.node.content {
            children.get_mut(taken).ok_or(CORRUPT)?.fill(second);
        }
        self.write_name_node(inode, &inner)
    }

    fn read_name_node(&mut self, inode: &Inode, logical: u64) -> Result<Found, Error> {
        let key = self.name_key()?;
        let reserved = self.volume.superblock()?.flags.reserved_elsewhere();
        let at = self.name_block(inode, logical)?;
        let mut raw = zeros();
        self.volume.read(at, &mut raw)?;
        let node = Node::decode(&raw, inode.naming(), reserved, |name| siphash(key, name))?;
        Ok(Found { logical, node })
    }

    fn write_name_node(&mut self, inode: &Inode, found: &Found) -> Result<(), Error> {
        let at = self.name_block(inode, found.logical)?;
        let raw = found.node.encode().ok_or(CORRUPT)?;
        self.volume.put(at, &raw)
    }

    /// The block of the disk that holds the node `logical` of the directory.
    fn name_block(&mut self, inode: &Inode, logical: u64) -> Result<u64, Error> {
        match self.find(inode, logical)? {
            Spot::Extent(extent) if logical < inode.size / BLOCK_BYTES && !extent.unwritten => {
                let inside = logical.saturating_sub(extent.logical);
                Ok(extent.physical.saturating_add(inside))
            }
            _ => Err(CORRUPT),
        }
    }

    /// Adds `node` at the end of the directory and gives its block there.
    pub(super) fn new_name_node(
        &mut self,
        owner: Owner,
        inode: &mut Inode,
        node: &Node,
    ) -> Result<u64, Error> {
        let size = inode.size.saturating_add(BLOCK_BYTES);
        if size > MAX_FILE {
            return Err(Error::Full);
        }
        let logical = inode.size / BLOCK_BYTES;
        let near = self.near(inode, logical)?;
        let physical = self.allocate(near, 1)?.first;
        let extent = Extent {
            logical,
            physical,
            len: 1,
            unwritten: false,
        };
        self.add_extent(owner, inode, extent)?;
        inode.size = size;
        let raw = node.encode().ok_or(CORRUPT)?;
        self.volume.put(physical, &raw)?;
        Ok(logical)
    }
}

/// Whether `found` is where the format says below `above`: at exactly the
/// places its bits lead to, or first in the directory without bits.
fn hangs_from(found: &Found, above: Option<&Found>) -> bool {
    let Some(above) = above else {
        return found.node.prefix.is_empty();
    };
    let Content::Inner(children) = &above.node.content else {
        return false;
    };
    places(above.node.prefix, found.node.prefix).is_some_and(|places| {
        let mut children = children.iter().enumerate();
        children.all(|(place, child)| places.contains(&place) == (*child == found.logical))
    })
}

const fn leaf(prefix: Prefix) -> Node {
    Node {
        prefix,
        content: Content::Leaf(Vec::new()),
    }
}

fn entries(node: &Node) -> &[Entry] {
    match &node.content {
        Content::Leaf(entries) => entries,
        Content::Inner(_) => &[],
    }
}
