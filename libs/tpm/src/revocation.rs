//! The NV index whose bits, once set, never clear again, and revoke the
//! disk slots sealed to them ([the final
//! volume](../../../docs/volume.md#revoking-a-slot)): a removed slot's object
//! opens no more, whatever older copy of the volume header brings it back.
//!
//! Attack: `fuzz tpm_responses`, `mutants libs/tpm/src/revocation.rs`

use alloc::vec::Vec;

use adkos_bytes::be;

use super::{
    Command, Hash, MALFORMED, NO_DA, NV_READ_PUBLIC, OWNER, OWNER_READ, POLICY_WRITE, RELEASE_HASH,
    Session, authenticated, define_space, index_is, name, nv_bytes, nv_policy, nv_read, policy_nv,
    secret_policy, undefine_space, written_name,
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

    /// The index's name: before its first write, and once `written`.
    fn name(&self, written: bool) -> Vec<u8> {
        if written {
            written_name(self.public())
        } else {
            name(RELEASE_HASH, &self.public())
        }
    }

    /// Defines the index under the owner hierarchy. No policy holds on it
    /// until [`Self::set`] writes it once, with no bit.
    #[must_use]
    pub fn define(&self) -> Vec<u8> {
        define_space(&self.public())
    }

    /// Checks, from an answer to [`read_public`], that the TPM holds this
    /// index and no other at its handle.
    pub fn is_held(&self, response: &[u8]) -> Result<bool, u32> {
        index_is(response, &self.public())
    }

    /// `TPM2_NV_SetBits`: sets `bits`, besides those set before, through
    /// `session`, a salted policy session that has run
    /// [`super::policy_secret`] with the writer and the reference; `written`
    /// tells whether the index was written before, which changes its name.
    #[must_use]
    pub fn set(&self, bits: u64, written: bool, session: &Session, nonce: &[u8]) -> Vec<u8> {
        let name = self.name(written);
        let parameters = bits.to_be_bytes();
        let cp_hash = session
            .hash
            .digest(&[&NV_SET_BITS.to_be_bytes()[..], &name, &name, &parameters].concat());
        Command::new(true, NV_SET_BITS)
            .u32(self.handle)
            .u32(self.handle)
            .session_auth(session, nonce, 0, &cp_hash)
            .bytes(&parameters)
            .finish()
    }

    /// Reads the written index with the owner hierarchy's empty auth value
    /// through `session`, a salted HMAC session, for [`bits`] to check.
    #[must_use]
    pub fn read(&self, session: &Session, nonce: &[u8]) -> Vec<u8> {
        nv_read(
            (OWNER, &OWNER.to_be_bytes()),
            (self.handle, &self.name(true)),
            SIZE,
            session,
            nonce,
        )
    }

    /// Requires in the policy session `session` that `bit` is clear; `None`
    /// for a bit past [`BITS`].
    #[must_use]
    pub fn policy_clear(&self, session: u32, bit: u8) -> Option<Vec<u8>> {
        let operand = mask(bit)?.to_be_bytes();
        Some(policy_nv(session, self.handle, &operand, BIT_CLEAR))
    }

    /// `digest` extended with [`Self::policy_clear`] on the written index.
    #[must_use]
    pub fn clear_policy(&self, hash: Hash, digest: &[u8], bit: u8) -> Option<Vec<u8>> {
        let operand = mask(bit)?.to_be_bytes();
        let name = self.name(true);
        Some(nv_policy(hash, digest, &name, &operand, BIT_CLEAR))
    }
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

/// Checks the answer to [`Index::set`] by its HMAC.
pub fn is_set(response: &[u8], session: &Session, nonce: &[u8]) -> Result<(), u32> {
    let (parameters, _, _) = authenticated(response, NV_SET_BITS, session, nonce)?;
    parameters.is_empty().then_some(()).ok_or(MALFORMED)
}

/// The bits set in an answer to [`Index::read`], once the response HMAC of
/// `session` proves they came from the TPM.
pub fn bits(response: &[u8], session: &Session, nonce: &[u8]) -> Result<u64, u32> {
    nv_bytes(response, session, nonce).map(be::u64)
}

#[cfg(test)]
mod tests;
