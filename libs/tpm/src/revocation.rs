//! The NV index whose bits, once set, never clear again, and revoke the
//! disk slots sealed to them ([the final
//! volume](../../../docs/volume.md#revoking-a-slot)): a removed slot's object
//! opens no more, whatever older copy of the volume header brings it back.
//!
//! Attack: `fuzz tpm_responses`, `mutants libs/tpm/src/revocation.rs`

use alloc::vec::Vec;

use adkos_bytes::be;

use super::{
    Command, Hash, IndexWrite, NO_DA, NV_READ_PUBLIC, OWNER, OWNER_READ, POLICY_WRITE,
    RELEASE_HASH, Session, define_space, done, index_missing, name, nv_bytes, nv_policy, nv_read,
    policy_nv, secret_policy, undefine_space, written_name,
};

/// Where an index may be: the next one is defined at the handle that the
/// one in use does not take.
pub const HANDLES: [u32; 2] = [0x0180_ad02, 0x0180_ad03];
/// The bits of an index.
pub const BITS: u8 = 64;
/// The size of an index, which holds one big-endian `u64`.
const SIZE: u16 = 8;
const NV_SET_BITS: u32 = 0x135;
/// `TPM_NT_BITS`: bits that are set and never cleared.
const NV_BITS: u32 = 2 << 4;
const ATTRIBUTES: u32 = POLICY_WRITE | NV_BITS | OWNER_READ | NO_DA;
/// `TPM_EO_BITCLEAR`: the bits set in the operand are clear in the index.
const BIT_CLEAR: u16 = 0x000b;

/// An index at one of [`HANDLES`], written only with `PolicySecret` of the
/// key named `writer` and the `policyRef` `reference`, which differs for
/// each volume and generation. The index's name covers both.
#[derive(Debug, Clone, Copy)]
pub struct Index<'a> {
    pub handle: u32,
    pub writer: &'a [u8],
    pub reference: &'a [u8; 32],
}

impl Index<'_> {
    /// The public area, before the first write.
    fn public(&self) -> Vec<u8> {
        Command(Vec::new())
            .u32(self.handle)
            .u16(RELEASE_HASH.id())
            .u32(ATTRIBUTES)
            .sized(&secret_policy(self.writer, self.reference))
            .u16(SIZE)
            .0
    }

    /// The index's name once written.
    fn name(&self) -> Vec<u8> {
        written_name(self.public())
    }

    /// Defines the index under the owner hierarchy. No policy holds on it
    /// until [`Self::begin`] writes it.
    #[must_use]
    pub fn define(&self) -> Vec<u8> {
        define_space(&self.public())
    }

    /// The first write of the index just defined, with every bit clear.
    #[must_use]
    pub fn begin(&self) -> IndexWrite {
        self.set(0, name(RELEASE_HASH, &self.public()))
    }

    /// Sets `bits`, besides those set before, in the written index.
    #[must_use]
    pub fn revoke(&self, bits: u64) -> IndexWrite {
        self.set(bits, self.name())
    }

    /// `TPM2_NV_SetBits` of `bits` in the index while it is named `name`.
    fn set(&self, bits: u64, name: Vec<u8>) -> IndexWrite {
        IndexWrite {
            code: NV_SET_BITS,
            index: self.handle,
            name,
            parameters: Vec::from(bits.to_be_bytes()),
        }
    }

    /// Reads the written index with the owner hierarchy's empty auth value
    /// through `session`, a salted HMAC session, for [`bits`] to check.
    #[must_use]
    pub fn read(&self, session: &Session, nonce: &[u8]) -> Vec<u8> {
        nv_read(
            (OWNER, &OWNER.to_be_bytes()),
            (self.handle, &self.name()),
            SIZE,
            session,
            nonce,
        )
    }

    /// `digest` extended with [`policy_clear`] for `bit` of the written
    /// index; `None` for a bit past [`BITS`].
    #[must_use]
    pub fn clear_policy(&self, hash: Hash, digest: &[u8], bit: u8) -> Option<Vec<u8>> {
        let operand = mask(bit)?.to_be_bytes();
        let name = self.name();
        Some(nv_policy(hash, digest, &name, &operand, BIT_CLEAR))
    }
}

/// The bit that a seal needs clear, by the handle of its index. The seal's
/// policy names the whole index, so another one at that handle opens
/// nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bit {
    pub handle: u32,
    pub number: u8,
}

/// The handle an index goes to after the one at `handle`, which is still
/// needed until the volume that names the new index is on the disk.
#[must_use]
pub const fn next_handle(handle: u32) -> u32 {
    let [first, second] = HANDLES;
    if handle == first { second } else { first }
}

/// Requires in the policy session `session` that `bit` is clear; `None` for
/// a bit past [`BITS`].
#[must_use]
pub fn policy_clear(session: u32, bit: Bit) -> Option<Vec<u8>> {
    let operand = mask(bit.number)?.to_be_bytes();
    Some(policy_nv(session, bit.handle, &operand, BIT_CLEAR))
}

/// Whether an answer to [`read_public`] shows an index at the handle, rather
/// than none (`TPM_RC_HANDLE`).
pub fn is_taken(response: &[u8]) -> Result<bool, u32> {
    match done(response) {
        Ok(()) => Ok(true),
        Err(0x18b) => Ok(false),
        Err(code) => Err(code),
    }
}

/// Whether `code` answers [`policy_clear`] for a bit that is set
/// (`TPM_RC_POLICY`), an index that is gone or was never written, or another
/// one at its handle: one the owner hierarchy cannot read
/// (`TPM_RC_NV_AUTHORIZATION`), one whose reads are locked
/// (`TPM_RC_NV_LOCKED`) or one too short (`TPM_RC_SIZE` on the operand).
#[must_use]
pub fn is_revoked(code: u32) -> bool {
    matches!(code, 0x126 | 0x148 | 0x149 | 0x1d5) || index_missing(code)
}

fn mask(bit: u8) -> Option<u64> {
    1u64.checked_shl(u32::from(bit))
}

/// `TPM2_NV_ReadPublic` of the index at `handle`, which needs no auth value.
#[must_use]
pub fn read_public(handle: u32) -> Vec<u8> {
    Command::new(false, NV_READ_PUBLIC).u32(handle).finish()
}

/// Deletes the index at `handle`, one of [`HANDLES`]; `None` for any other
/// handle. No object sealed to it opens again.
#[must_use]
pub fn undefine(handle: u32) -> Option<Vec<u8>> {
    HANDLES.contains(&handle).then(|| undefine_space(handle))
}

/// The bits set in an answer to [`Index::read`], once the response HMAC of
/// `session` proves they came from the TPM.
pub fn bits(response: &[u8], session: &Session, nonce: &[u8]) -> Result<u64, u32> {
    nv_bytes(response, session, nonce).map(be::u64)
}

#[cfg(test)]
mod tests;
