//! The keys of a volume and what each of them does: every block is encrypted
//! for its own number, and a tag over its encrypted bytes shows a block that
//! was changed or moved.
//!
//! Crypto: ours: adkfs tags; wraps adkos-crypto
//!
//! Attack: `fuzz fs_v7_volume`

use alloc::vec::Vec;

use adkos_crypto::{Secret, Xts, blake2b_keyed, same_bytes};

use super::{Block, KEY, TAG};

/// The tag of a block never written, or freed.
pub(super) const NO_TAG: Tag = [0; TAG];

pub(super) type Tag = [u8; TAG];

/// The keys of a volume, each for one use.
#[expect(
    missing_debug_implementations,
    reason = "it holds secrets, which are never formatted"
)]
pub struct Keys {
    /// Encrypts every block.
    pub data: Xts,
    /// Tags blocks and tree nodes.
    pub tag: Secret<[u8; KEY]>,
    /// Tags the superblock.
    pub superblock: Secret<[u8; KEY]>,
    /// Joins the blocks of a transaction to its superblock.
    pub digest: Secret<[u8; KEY]>,
    /// Tags the logical commits.
    pub log: Secret<[u8; KEY]>,
}

impl Keys {
    pub(super) fn encrypt(&self, number: u64, block: &mut Block) {
        self.data.encrypt(number, block);
    }

    pub(super) fn decrypt(&self, number: u64, block: &mut Block) {
        self.data.decrypt(number, block);
    }

    /// The tag of block `number`, whose encrypted bytes are `stored`.
    pub(super) fn tag(&self, number: u64, stored: &Block) -> Tag {
        let mut tag = NO_TAG;
        let parts: [&[u8]; 2] = [&number.to_le_bytes(), stored];
        blake2b_keyed(&mut tag, self.tag.expose(), &parts);
        if tag == NO_TAG {
            tag[0] = 1;
        }
        tag
    }

    /// Whether `stored` are the bytes of block `number` that `tag` is for.
    pub(super) fn is_genuine(&self, number: u64, stored: &Block, tag: &Tag) -> bool {
        same_bytes(&self.tag(number, stored), tag)
    }

    /// The digest of the encrypted `blocks` of a transaction and their numbers,
    /// in order.
    pub(super) fn digest(&self, numbers: &[u64], blocks: &[Block]) -> Tag {
        let numbers: Vec<[u8; 8]> = numbers.iter().map(|number| number.to_le_bytes()).collect();
        let parts: Vec<&[u8]> = numbers
            .iter()
            .zip(blocks)
            .flat_map(|(number, stored)| [&number[..], &stored[..]])
            .collect();
        let mut digest = NO_TAG;
        blake2b_keyed(&mut digest, self.digest.expose(), &parts);
        digest
    }

    /// The tag of the log block `raw`, whose own tag is zeros there. `before`
    /// is the tag of the log block before it, or the superblock's own.
    pub(super) fn log_tag(&self, before: &Tag, raw: &Block) -> Tag {
        let mut tag = NO_TAG;
        blake2b_keyed(&mut tag, self.log.expose(), &[before, raw]);
        tag
    }
}

#[cfg(test)]
mod tests;
