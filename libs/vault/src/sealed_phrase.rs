//! The device phrase of a server that is installed without a screen, in a file that only
//! its administrator opens (`docs/authority.md`, The phrase of a server). It is a
//! prototype: nothing makes such a file yet.
//!
//! The two key exchanges are of whoever calls: here come their secrets, and nothing opens
//! with only one of them.
//!
//! Attack: `fuzz sealed_phrase`

use alloc::vec::Vec;

use adkos_crypto::{Secret, TAG, derive, open as unseal, seal};
use adkos_sign::Sha512;

use crate::phrase::PHRASE;
use crate::{Key, NONCE, split};

/// The first bytes of the file.
pub const MAGIC: &[u8; 15] = b"adkos-phrase-1\0";
/// The key of an administrator: its suite, 1 as a `u16`, the public key of X25519 and
/// that of ML-KEM-768.
pub const RECIPIENT: usize = 2 + SHARE + 1184;
/// Bytes of the X25519 public key that is drawn for this file alone.
pub const SHARE: usize = 32;
/// Bytes of the ML-KEM-768 ciphertext.
pub const CIPHERTEXT: usize = 1088;
/// Bytes of the whole file.
pub const FILE: usize = MAGIC.len() + NAMES + SHARE + CIPHERTEXT + NONCE + PHRASE + TAG;

const SUITE: [u8; 2] = 1_u16.to_le_bytes();
const ID: usize = 64;
const NAMES: usize = ID + ID + 32 + 32;

/// What the file says in the clear and nobody can change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Names {
    /// The [`recipient`] that it is for.
    pub recipient: [u8; ID],
    /// The identity of the signed document that the machine was installed from, so that
    /// its administrator sees whether it is the one that they signed.
    pub setup: [u8; ID],
    /// The volume, from which the key of the machine is made too.
    pub volume: [u8; 32],
    /// The installation id.
    pub machine: [u8; 32],
}

/// What went to the administrator's key, in the clear.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sent<'a> {
    pub share: &'a [u8; SHARE],
    pub ciphertext: &'a [u8; CIPHERTEXT],
}

/// The secrets that both key exchanges gave.
pub struct Shared {
    pub x25519: Secret<[u8; 32]>,
    pub ml_kem: Secret<[u8; 32]>,
}

impl core::fmt::Debug for Shared {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        out.debug_struct("Shared").finish_non_exhaustive()
    }
}

/// A file as it is read, before anything of it is known to be true.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sealed<'a> {
    pub names: Names,
    pub sent: Sent<'a>,
    nonce: [u8; NONCE],
    kept: [u8; PHRASE],
    tag: &'a [u8; TAG],
}

/// The identifier of an administrator's key, or `None` for one of another suite or
/// length.
#[must_use]
pub fn recipient(key: &[u8]) -> Option<[u8; ID]> {
    let is_known = key.len() == RECIPIENT && key.starts_with(&SUITE);
    is_known.then(|| {
        let mut hash = Sha512::default();
        hash.update(b"adkos-kem-key-1\0");
        hash.update(key);
        hash.finish()
    })
}

/// The file with `phrase`. `shared` is what the two exchanges gave for `sent`, which must
/// be drawn for this file alone, as `nonce`.
#[must_use]
pub fn close(
    phrase: &[u8; PHRASE],
    names: &Names,
    sent: Sent<'_>,
    shared: &Shared,
    nonce: &[u8; NONCE],
) -> Vec<u8> {
    let mut kept = *phrase;
    let tag = seal(key(names, sent, shared).expose(), nonce, &mut kept);
    [
        &MAGIC[..],
        &names.bytes(),
        sent.share,
        sent.ciphertext,
        nonce,
        &kept,
        &tag,
    ]
    .concat()
}

/// The parts of a file, or `None` if it is not one.
#[must_use]
pub fn read(file: &[u8]) -> Option<Sealed<'_>> {
    let rest = file.strip_prefix(MAGIC)?;
    let (recipient, rest) = split::<ID>(rest)?;
    let (setup, rest) = split::<ID>(rest)?;
    let (volume, rest) = split::<32>(rest)?;
    let (machine, rest) = split::<32>(rest)?;
    let (share, rest) = rest.split_first_chunk()?;
    let (ciphertext, rest) = rest.split_first_chunk()?;
    let (nonce, rest) = split::<NONCE>(rest)?;
    let (kept, tag) = split::<PHRASE>(rest)?;
    Some(Sealed {
        names: Names {
            recipient,
            setup,
            volume,
            machine,
        },
        sent: Sent { share, ciphertext },
        nonce,
        kept,
        tag: tag.try_into().ok()?,
    })
}

impl Sealed<'_> {
    /// The phrase, or `None` if `shared` is not what this file was closed with or any of it
    /// changed. Anybody can close one for a public key, so whoever opens it still has to
    /// see that `setup` is what they signed and that the machine has the key that this
    /// phrase gives.
    #[must_use]
    pub fn open(&self, shared: &Shared) -> Option<Secret<[u8; PHRASE]>> {
        let key = key(&self.names, self.sent, shared);
        let mut phrase = Secret::new(self.kept);
        unseal(key.expose(), &self.nonce, phrase.expose_mut(), self.tag).then_some(phrase)
    }
}

impl Names {
    fn bytes(&self) -> Vec<u8> {
        [
            &self.recipient[..],
            &self.setup,
            &self.volume,
            &self.machine,
        ]
        .concat()
    }
}

fn key(names: &Names, sent: Sent<'_>, shared: &Shared) -> Secret<Key> {
    let secret = Secret::new(
        [
            &shared.x25519.expose()[..],
            shared.ml_kem.expose(),
            sent.share,
            sent.ciphertext,
        ]
        .concat(),
    );
    let info = [&b"adkos-crypt5 sealed phrase\0"[..], &names.bytes()].concat();
    Secret::new(derive(secret.expose(), &[], &info))
}

#[cfg(test)]
mod tests;
