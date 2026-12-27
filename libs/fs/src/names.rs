//! Directories and paths: a hash tree of names per directory, keyed with
//! SipHash-2-4 on current volumes so that names cannot be chosen to collide
//! (format 4 volumes use unkeyed FNV-1a).
//!
//! Attack: `fuzz fs_image`, `fuzz serve_file`

use alloc::collections::BTreeMap;

use alloc::vec::Vec;

use adkos_bytes::le;

use super::{
    BLOCK, BLOCK_BYTES, Device, ENTRY_HEADER, Error, Fs, INNER, Kind, LEAF, MAX_NAME, NODE_HEADER,
    Record, Result, cut,
};

const LEVELS: u32 = 16;

impl<D: Device> Fs<D> {
    /// The hash of `name` in this volume's directories.
    fn hash(&self, name: &str) -> u64 {
        self.key
            .map_or_else(|| unkeyed(name), |key| hash(key, name))
    }

    pub(crate) fn parent<'p>(&mut self, path: &'p str) -> Result<(u32, &'p str)> {
        let path = path.trim_end_matches('/');
        let (directory, name) = path.rsplit_once('/').unwrap_or(("", path));
        if !valid_name(name) {
            return Err(Error::BadName);
        }
        let (parent, kind, _) = self.lookup(directory)?;
        if kind != Kind::Directory {
            return Err(Error::NotDirectory);
        }
        Ok((parent, name))
    }

    fn node(&mut self, directory: u32, block: u64) -> Result<[u8; BLOCK]> {
        let mut data = [0; BLOCK];
        let offset = block.checked_mul(BLOCK as u64).ok_or(Error::Corrupt)?;
        if self.read(directory, offset, &mut data)? != BLOCK {
            return Err(Error::Corrupt);
        }
        Ok(data)
    }

    fn put_node(&mut self, directory: u32, block: u64, data: &[u8; BLOCK]) -> Result<()> {
        let offset = block.checked_mul(BLOCK_BYTES).ok_or(Error::Corrupt)?;
        self.write_range(directory, offset, data)
    }

    /// Finds `name` in a directory: its leaf block, its offset there and its inode.
    pub(crate) fn find(&mut self, directory: u32, name: &str) -> Result<Option<(u64, usize, u32)>> {
        let node = self.load(directory)?;
        if node.kind() != Some(Kind::Directory) {
            return Err(Error::NotDirectory);
        }
        if node.size == 0 {
            return Ok(None);
        }
        let key = self.hash(name);
        let mut block = 0;
        for level in 0..=LEVELS {
            let data = self.node(directory, block)?;
            match data[0] {
                INNER if level < LEVELS => {
                    block = child(&data, nibble(key, level))?;
                    if block == 0 {
                        return Ok(None);
                    }
                }
                LEAF => {
                    return Ok(entries(&data)?
                        .into_iter()
                        .find(|record| record.name == name)
                        .map(|record| (block, record.at, record.inode)));
                }
                _ => break,
            }
        }
        Err(Error::Corrupt)
    }

    /// Adds an entry to the directory's hash trie: a full leaf becomes an inner node
    /// whose 16 children split its entries by the next four bits of their hashes.
    pub(crate) fn insert(&mut self, directory: u32, name: &str, inode: u32) -> Result<()> {
        let key = self.hash(name);
        let entry = entry_bytes(inode, name)?;
        loop {
            let end = self.load(directory)?.size / BLOCK_BYTES;
            if end == 0 {
                return self.put_node(directory, 0, &leaf(core::slice::from_ref(&entry))?);
            }
            let (mut block, mut level) = (0, 0);
            let mut data = self.node(directory, block)?;
            while data[0] == INNER && level < LEVELS {
                let next = child(&data, nibble(key, level))?;
                if next == 0 {
                    set_child(&mut data, nibble(key, level), end)?;
                    self.put_node(directory, end, &leaf(core::slice::from_ref(&entry))?)?;
                    return self.put_node(directory, block, &data);
                }
                (block, level) = (next, level.saturating_add(1));
                data = self.node(directory, block)?;
            }
            if data[0] != LEAF {
                return Err(Error::Corrupt);
            }
            let used = used(&data);
            if let Some(free) = data[NODE_HEADER..]
                .get_mut(used..)
                .and_then(|free| free.get_mut(..entry.len()))
            {
                free.copy_from_slice(&entry);
                set_used(&mut data, used.saturating_add(entry.len()));
                return self.put_node(directory, block, &data);
            }
            if level >= LEVELS {
                return Err(Error::Full);
            }
            let mut groups: BTreeMap<usize, Vec<Vec<u8>>> = BTreeMap::new();
            for record in entries(&data)? {
                groups
                    .entry(nibble(self.hash(record.name), level))
                    .or_default()
                    .push(entry_bytes(record.inode, record.name)?);
            }
            let mut inner = [0; BLOCK];
            inner[0] = INNER;
            for (fresh, (&slot, group)) in (end..).zip(&groups) {
                set_child(&mut inner, slot, fresh)?;
                self.put_node(directory, fresh, &leaf(group)?)?;
            }
            self.put_node(directory, block, &inner)?;
        }
    }

    pub(crate) fn unlink(&mut self, directory: u32, block: u64, at: usize) -> Result<()> {
        let mut data = self.node(directory, block)?;
        cut(&mut data, at).ok_or(Error::Corrupt)?;
        self.put_node(directory, block, &data)
    }
}

pub(crate) fn segments(path: &str) -> impl Iterator<Item = &str> {
    path.split('/').filter(|segment| !segment.is_empty())
}

/// Names are 1 to 255 bytes of UTF-8 without `/`, white space or control characters,
/// and never `.` or `..`.
fn valid_name(name: &str) -> bool {
    (1..=MAX_NAME).contains(&name.len())
        && name != "."
        && name != ".."
        && name
            .chars()
            .all(|c| c != '/' && !c.is_whitespace() && !c.is_control())
}

/// FNV-1a of `name`: the name hash of a volume without a name key
/// (format 4).
pub(crate) fn unkeyed(name: &str) -> u64 {
    name.bytes().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    })
}

/// SipHash-2-4 of `name` under the volume's key.
pub(crate) fn hash(key: [u64; 2], name: &str) -> u64 {
    siphash(key, name.as_bytes())
}

/// SipHash-2-4 of `bytes`.
pub(crate) fn siphash(key: [u64; 2], bytes: &[u8]) -> u64 {
    fn round(v: &mut [u64; 4]) {
        v[0] = v[0].wrapping_add(v[1]);
        v[1] = v[1].rotate_left(13) ^ v[0];
        v[0] = v[0].rotate_left(32);
        v[2] = v[2].wrapping_add(v[3]);
        v[3] = v[3].rotate_left(16) ^ v[2];
        v[0] = v[0].wrapping_add(v[3]);
        v[3] = v[3].rotate_left(21) ^ v[0];
        v[2] = v[2].wrapping_add(v[1]);
        v[1] = v[1].rotate_left(17) ^ v[2];
        v[2] = v[2].rotate_left(32);
    }
    fn compress(v: &mut [u64; 4], m: u64, rounds: usize) {
        v[3] ^= m;
        for _ in 0..rounds {
            round(v);
        }
        v[0] ^= m;
    }
    let mut v = [
        key[0] ^ 0x736f_6d65_7073_6575,
        key[1] ^ 0x646f_7261_6e64_6f6d,
        key[0] ^ 0x6c79_6765_6e65_7261,
        key[1] ^ 0x7465_6462_7974_6573,
    ];
    let (chunks, rest) = bytes.as_chunks();
    for chunk in chunks {
        compress(&mut v, le::u64(*chunk), 2);
    }
    let mut last = [0; 8];
    for (to, from) in last.iter_mut().zip(rest) {
        *to = *from;
    }
    last[7] = bytes.len().to_le_bytes()[0];
    compress(&mut v, le::u64(last), 2);
    v[2] ^= 0xff;
    for _ in 0..4 {
        round(&mut v);
    }
    v[0] ^ v[1] ^ v[2] ^ v[3]
}

fn nibble(hash: u64, level: u32) -> usize {
    usize::try_from((hash >> level.saturating_mul(4)) & 0xf).unwrap_or(0)
}

/// The child of an inner node in `slot`, 0 for none.
fn child(inner: &[u8; BLOCK], slot: usize) -> Result<u64> {
    child_slots(inner)
        .get(slot)
        .map(|child| u64::from(le::u32(*child)))
        .ok_or(Error::Corrupt)
}

fn set_child(inner: &mut [u8; BLOCK], slot: usize, block: u64) -> Result<()> {
    let block = u32::try_from(block).map_err(|_| Error::TooLarge)?;
    *inner[NODE_HEADER..]
        .as_chunks_mut()
        .0
        .get_mut(slot)
        .ok_or(Error::Corrupt)? = block.to_le_bytes();
    Ok(())
}

pub(crate) fn used(leaf: &[u8; BLOCK]) -> usize {
    usize::from(le::u16([leaf[2], leaf[3]]))
}

pub(crate) fn set_used(leaf: &mut [u8; BLOCK], used: usize) {
    leaf[2..4].copy_from_slice(&u16::try_from(used).unwrap_or(u16::MAX).to_le_bytes());
}

pub(crate) fn leaf(entries: &[Vec<u8>]) -> Result<[u8; BLOCK]> {
    let mut data = [0; BLOCK];
    data[0] = LEAF;
    let mut used: usize = 0;
    for entry in entries {
        let end = used.saturating_add(entry.len());
        data[NODE_HEADER..]
            .get_mut(used..end)
            .ok_or(Error::Corrupt)?
            .copy_from_slice(entry);
        used = end;
    }
    set_used(&mut data, used);
    Ok(data)
}

/// The entries of a leaf, refusing any that overrun it or hold a name that
/// could not be created.
pub(crate) fn entries(leaf: &[u8; BLOCK]) -> Result<Vec<Record<'_>>> {
    let end = NODE_HEADER.saturating_add(used(leaf));
    let mut rest = leaf.get(NODE_HEADER..end).ok_or(Error::Corrupt)?;
    let mut found = Vec::new();
    while !rest.is_empty() {
        let at = end.saturating_sub(rest.len());
        let (&[i0, i1, i2, i3, len], tail) = rest
            .split_first_chunk::<ENTRY_HEADER>()
            .ok_or(Error::Corrupt)?;
        let (name, tail) = tail
            .split_at_checked(usize::from(len))
            .ok_or(Error::Corrupt)?;
        found.push(Record {
            at,
            inode: le::u32([i0, i1, i2, i3]),
            name: core::str::from_utf8(name)
                .ok()
                .filter(|name| valid_name(name))
                .ok_or(Error::Corrupt)?,
        });
        rest = tail;
    }
    Ok(found)
}

fn child_slots(inner: &[u8; BLOCK]) -> &[[u8; 4]] {
    inner[NODE_HEADER..].as_chunks().0
}

/// The bytes of a directory entry: the inode, the length of the name and the name.
fn entry_bytes(inode: u32, name: &str) -> Result<Vec<u8>> {
    let len = u8::try_from(name.len()).map_err(|_| Error::BadName)?;
    let mut entry = Vec::with_capacity(ENTRY_HEADER.saturating_add(name.len()));
    entry.extend_from_slice(&inode.to_le_bytes());
    entry.push(len);
    entry.extend_from_slice(name.as_bytes());
    Ok(entry)
}
