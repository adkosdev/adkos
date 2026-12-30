//! Commits: the changes and the tree nodes above them become one transaction,
//! which the journal keeps whole until every block of it is home.
//!
//! Attack: `fuzz fs_v7_volume`,
//! `libs/fs/src/v7/volume/power_cuts.rs::a_power_cut_keeps_whole_commits`

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::collections::btree_map::Entry;
use alloc::vec;
use alloc::vec::Vec;

use super::super::crypt::{Keys, Tag};
use super::super::groups::{JOURNAL, levels, set_tag, tree_node};
use super::super::journal::{Descriptor, FIRST_SLOT};
use super::super::superblock::Superblock;
use super::super::{BLOCK, Block, Refused, Reserved, copy, zeros};
use super::changes::Changes;
use super::log::{self, Next};
use super::{CORRUPT, Device, Error, Identity, LogUse, State, Volume};

/// The blocks of a commit, encrypted.
pub(super) struct Transaction {
    descriptor: Box<Block>,
    /// Where each block goes, rising from the superblock.
    numbers: Vec<u64>,
    blocks: Vec<Block>,
}

impl Transaction {
    /// The bytes that go to block `number`, if the transaction has it.
    pub(super) fn block(&self, number: u64) -> Option<&Block> {
        self.blocks.get(self.numbers.binary_search(&number).ok()?)
    }

    /// Writes the transaction to the journal and then home; false once the
    /// disk refuses.
    fn write(&self, device: &mut impl Device) -> bool {
        device.write(FIRST_SLOT, &self.blocks)
            && write_one(device, JOURNAL, &self.descriptor)
            && device.flush()
            && self.write_homes(device)
            && device.flush()
            && write_one(device, JOURNAL, &[0; BLOCK])
    }

    /// Writes each block where it goes, those that follow each other at once.
    fn write_homes(&self, device: &mut impl Device) -> bool {
        let mut left = self.blocks.as_slice();
        self.numbers
            .chunk_by(|one, next| one.checked_add(1) == Some(*next))
            .all(|run| {
                let (Some(first), Some((now, later))) =
                    (run.first(), left.split_at_checked(run.len()))
                else {
                    return false;
                };
                left = later;
                device.write(*first, now)
            })
    }
}

fn write_one(device: &mut impl Device, number: u64, stored: &Block) -> bool {
    device.write(number, core::slice::from_ref(stored))
}

/// The volume as the disk has it.
pub(super) struct Found {
    /// The bytes of the superblock in force.
    pub first: Box<Block>,
    pub superblock: Superblock,
    /// The transaction that superblock comes from, when it may not be home.
    pub transaction: Option<Transaction>,
}

/// Finds the superblock in force, which may still be in the journal.
pub(super) fn load(
    device: &mut impl Device,
    keys: &Keys,
    identity: &Identity,
) -> Result<Found, Error> {
    let mut first = zeros();
    let home = match read_one(device, 0, &mut first) {
        Ok(()) => open_superblock(first, keys, identity),
        Err(error) => Err(error),
    };
    if matches!(home, Err(Error::Refused(Refused::Unsupported))) {
        return home;
    }
    let at_home = home.as_ref().ok().map(|home| home.superblock.generation);
    journaled(device, keys, identity, at_home)?.map_or(home, Ok)
}

/// The superblock whose encrypted bytes are `first`, when it is one of the
/// volume of `identity`.
fn open_superblock(
    mut first: Box<Block>,
    keys: &Keys,
    identity: &Identity,
) -> Result<Found, Error> {
    keys.decrypt(0, &mut first);
    let superblock = Superblock::decode(&first, keys.superblock.expose())?;
    if !is_of(&superblock, identity) {
        return Err(CORRUPT);
    }
    Ok(Found {
        first,
        superblock,
        transaction: None,
    })
}

fn is_of(superblock: &Superblock, identity: &Identity) -> bool {
    superblock.suite == identity.suite
        && superblock.volume == identity.volume
        && superblock.space.blocks() <= identity.available
}

/// The transaction in the journal, if a whole one is there that follows the
/// superblock of generation `at_home` or made it.
fn journaled(
    device: &mut impl Device,
    keys: &Keys,
    identity: &Identity,
    at_home: Option<u64>,
) -> Result<Option<Found>, Error> {
    let mut stored = zeros();
    read_one(device, JOURNAL, &mut stored)?;
    let mut raw = stored.clone();
    keys.decrypt(JOURNAL, &mut raw);
    let Some(descriptor) = Descriptor::decode(&raw, Reserved::Any) else {
        return Ok(None);
    };
    let mut blocks = vec![[0; BLOCK]; descriptor.numbers.len()];
    if !device.read(FIRST_SLOT, &mut blocks) {
        return Err(Error::Device);
    }
    let since = descriptor
        .generation
        .checked_sub(at_home.unwrap_or(descriptor.generation));
    if !matches!(since, Some(0 | 1)) || !is_whole(&descriptor, &blocks, keys) {
        return Ok(None);
    }
    let Some(first) = blocks.first() else {
        return Ok(None);
    };
    let mut found = match open_superblock(copy(first), keys, identity) {
        Ok(found) => found,
        Err(Error::Refused(Refused::Corrupt)) => return Ok(None),
        Err(error) => return Err(error),
    };
    if !describes(&descriptor, &found.superblock)
        || Descriptor::decode(&raw, found.superblock.flags.reserved_elsewhere()).is_none()
    {
        return Ok(None);
    }
    found.transaction = Some(Transaction {
        descriptor: stored,
        numbers: descriptor.numbers,
        blocks,
    });
    Ok(Some(found))
}

/// Whether `blocks` are all those of one commit, the one that `descriptor`
/// names. Only such a commit counts, also when its superblock has features
/// this release does not know.
fn is_whole(descriptor: &Descriptor, blocks: &[Block], keys: &Keys) -> bool {
    let (Some((first, others)), Some((_, numbers))) =
        (blocks.split_first(), descriptor.numbers.split_first())
    else {
        return false;
    };
    let mut first = copy(first);
    keys.decrypt(0, &mut first);
    let made = Superblock::commit(&first, keys.superblock.expose());
    made == Some((descriptor.generation, keys.digest(numbers, others)))
}

/// Whether every block of `descriptor` is inside the volume of `superblock` and
/// outside its journal, and not more of them than its slots.
fn describes(descriptor: &Descriptor, superblock: &Superblock) -> bool {
    let (space, count) = (superblock.space, descriptor.numbers.len());
    count <= space.journal().slots() as usize
        && descriptor
            .numbers
            .iter()
            .all(|number| *number < space.blocks() && !space.journal().blocks().contains(number))
}

fn read_one(device: &mut impl Device, number: u64, block: &mut Block) -> Result<(), Error> {
    if device.read(number, core::slice::from_mut(block)) {
        Ok(())
    } else {
        Err(Error::Device)
    }
}

impl<D: Device> Volume<D> {
    /// Puts every change since the last commit on the disk, all of them or
    /// none, and safe from a power loss.
    ///
    /// # Errors
    ///
    /// [`Error::Device`] when the disk refuses, or refused a write of the
    /// changes before. Whether they were kept is then read from the disk by the
    /// next call.
    pub fn commit(&mut self) -> Result<(), Error> {
        self.check_writable()?;
        if self.half_written {
            self.abort();
            return Err(Error::Device);
        }
        let was_logged = self.is_logged();
        if !self.is_changed() && !was_logged {
            return Ok(());
        }
        self.keep();
        let prepared = match self.prepare() {
            Ok(prepared) => prepared,
            Err(error) => {
                self.forget();
                if was_logged {
                    self.state = State::Failed;
                }
                return Err(error);
            }
        };
        let is_safe = !self.unsafe_writes || self.device.flush();
        if !is_safe || !prepared.transaction.write(&mut self.device) {
            self.forget();
            self.state = State::Failed;
            self.in_doubt = Some(prepared.first);
            return Err(Error::Device);
        }
        self.unsafe_writes = false;
        self.log_end = Next::after(&prepared.first);
        self.log_use = LogUse::Open;
        self.in_force = prepared.first;
        self.current = prepared.superblock;
        for (number, node) in prepared.nodes {
            self.nodes.keep(number, node);
        }
        self.forget();
        Ok(())
    }

    /// Forgets every change on top of the superblock in force.
    fn forget(&mut self) {
        self.logged = Changes::on(&self.current);
        self.abort();
    }

    /// The transaction that makes the changes, with nothing written yet.
    fn prepare(&mut self) -> Result<Prepared, Error> {
        let mut blocks = BTreeMap::new();
        let mut tags = self.logged.tags.clone();
        for (number, content) in &self.logged.contents {
            let mut stored = content.clone();
            self.keys.encrypt(*number, &mut stored);
            tags.insert(*number, self.keys.tag(*number, &stored));
            blocks.insert(*number, stored);
        }
        let mut superblock = self.logged.superblock;
        let mut nodes = Vec::new();
        let top = levels(self.current.space.blocks());
        for level in 0..levels(self.space.blocks()) {
            if level == top {
                self.lead_to_old_top(&mut tags);
            }
            tags = self.prepare_level(level, &tags, &mut nodes, &mut blocks)?;
        }
        if let Some(root) = tags.into_values().next() {
            superblock.root = root;
        }
        let mut numbers: Vec<u64> = blocks.keys().copied().collect();
        let mut stored = vec![[0; BLOCK]; numbers.len().saturating_add(1)];
        let (own, others) = stored.split_first_mut().ok_or(CORRUPT)?;
        for (to, from) in others.iter_mut().zip(blocks.values()) {
            *to = **from;
        }
        superblock.digest = self.keys.digest(&numbers, others);
        let generation = self.current.generation.checked_add(1).ok_or(CORRUPT)?;
        superblock.generation = generation;
        let first = self.encode_superblock(&superblock)?;
        *own = *first;
        self.keys.encrypt(0, own);
        numbers.insert(0, 0);
        let descriptor = Descriptor {
            generation,
            numbers,
        };
        let mut raw = descriptor.encode().ok_or(Error::TooLarge)?;
        self.keys.encrypt(JOURNAL, &mut raw);
        Ok(Prepared {
            transaction: Transaction {
                descriptor: raw,
                numbers: descriptor.numbers,
                blocks: stored,
            },
            first,
            superblock,
            nodes,
        })
    }

    /// The bytes of `superblock`, over those in force; refused when they would
    /// not mount again as the same volume.
    fn encode_superblock(&self, superblock: &Superblock) -> Result<Box<Block>, Error> {
        let key = self.keys.superblock.expose();
        let mut first = self.in_force.clone();
        superblock.encode(&mut first, key);
        let is_same = superblock.space == self.space
            && superblock.name_key == self.current.name_key
            && is_of(superblock, &self.identity);
        if is_same && Superblock::decode(&first, key)? == *superblock {
            Ok(first)
        } else {
            Err(CORRUPT)
        }
    }

    /// Puts `tags`, each under a block it leads to, in their nodes of `level`,
    /// and gives the tags of those nodes under the same blocks.
    fn prepare_level(
        &mut self,
        level: u32,
        tags: &BTreeMap<u64, Tag>,
        nodes: &mut Vec<(u64, Box<Block>)>,
        blocks: &mut BTreeMap<u64, Box<Block>>,
    ) -> Result<BTreeMap<u64, Tag>, Error> {
        let mut changed: BTreeMap<u64, (u64, Box<Block>)> = BTreeMap::new();
        for (block, tag) in tags {
            let (_, node) = match changed.entry(tree_node(level, *block)) {
                Entry::Occupied(known) => known.into_mut(),
                Entry::Vacant(new) => new.insert((*block, self.old_node(level, *block)?)),
            };
            set_tag(node, level, *block, *tag);
        }
        let mut above = BTreeMap::new();
        for (number, (block, node)) in changed {
            let mut stored = node.clone();
            self.keys.encrypt(number, &mut stored);
            above.insert(block, self.keys.tag(number, &stored));
            nodes.push((number, node));
            blocks.insert(number, stored);
        }
        Ok(above)
    }

    /// Makes the first level that the volume lacks lead to the top node it has:
    /// `tags` already does when that node changes, and is empty otherwise.
    fn lead_to_old_top(&self, tags: &mut BTreeMap<u64, Tag>) {
        if tags.is_empty() {
            tags.insert(0, self.current.root);
        }
    }

    /// The tree node to change of `level` on the way to `block`: an empty one at
    /// a level the volume does not have yet, whose first node leads to all of it.
    fn old_node(&mut self, level: u32, block: u64) -> Result<Box<Block>, Error> {
        if level < levels(self.current.space.blocks()) {
            self.node(level, block).map(copy)
        } else {
            Ok(zeros())
        }
    }

    /// Makes the volume read from the disk safe from a power loss: after a commit
    /// that failed, only the disk's cache may hold it.
    ///
    /// # Errors
    ///
    /// Those of [`Volume::commit`].
    pub fn secure(&mut self) -> Result<(), Error> {
        self.recover()?;
        if self.held.is_none() {
            return Ok(());
        }
        self.check_writable()?;
        if self.land() {
            Ok(())
        } else {
            Err(Error::Device)
        }
    }

    /// Writes a transaction the journal still holds home, all of it again: the
    /// disk may have lost the copy in the journal after a flush that failed.
    pub(super) fn land(&mut self) -> bool {
        if let Some(held) = self.held.take()
            && !held.write(&mut self.device)
        {
            self.held = Some(held);
        }
        self.held.is_none()
    }

    /// After a commit that failed, reads from the disk what is in force. Only
    /// what was so before or what the commit made is taken, so a disk that
    /// refuses a write cannot put an older volume in place of this one.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] while the log holds changes that were not taken.
    pub(super) fn recover(&mut self) -> Result<(), Error> {
        self.reload()?;
        if self.found.as_ref().is_some_and(|log| !log.is_empty()) {
            return Err(CORRUPT);
        }
        Ok(())
    }

    pub(super) fn reload(&mut self) -> Result<(), Error> {
        if self.state != State::Failed {
            return Ok(());
        }
        let found = load(&mut self.device, &self.keys, &self.identity)?;
        if found.first != self.in_force && Some(&found.first) != self.in_doubt.as_ref() {
            return Err(CORRUPT);
        }
        let safe = (found.first == self.in_force).then_some(self.log_end);
        let (log, log_end) = log::load(&mut self.device, &self.keys, &found, safe)?;
        self.log_use = LogUse::after_reading(&log);
        self.found = Some(log);
        self.log_end = safe.unwrap_or(log_end);
        self.nodes.forget();
        self.in_force = found.first;
        self.in_doubt = None;
        self.current = found.superblock;
        self.held = found.transaction;
        self.state = State::InUse;
        self.forget();
        Ok(())
    }
}

/// A commit ready to be written, and what is in force after it.
struct Prepared {
    transaction: Transaction,
    first: Box<Block>,
    superblock: Superblock,
    nodes: Vec<(u64, Box<Block>)>,
}
