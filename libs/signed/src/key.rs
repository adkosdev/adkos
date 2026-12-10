//! Public keys as their key record holds them, and the identifier that
//! names a key in an envelope.

use adkos_sign::{PUBLIC_KEY, ROOT_PUBLIC_KEY, ROOT_SIGNATURE, SIGNATURE};

use super::{Error, Kind, MAX_ROOT, message};

/// Bytes in a key identifier: a SHA-512.
pub const KEY_ID: usize = 64;
const KEY_DOMAIN: &[u8] = b"adkos-key-1\0";
const CLASSIC_KEY: usize = 32;
/// The longest domain of a [`Kind`], with its 0.
pub(super) const MAX_DOMAIN: usize = 24;

/// The algorithms a signature uses, all of which must verify.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Suite {
    /// Ed25519 and ML-DSA-65 with context `adkos`, as boot and programs.
    Hybrid = 1,
    /// [`Suite::Hybrid`] and SLH-DSA-SHAKE-192s, for root keys.
    Root = 2,
}

impl Suite {
    pub(super) fn from_u16(value: u16) -> Option<Self> {
        [Self::Hybrid, Self::Root]
            .into_iter()
            .find(|suite| *suite as u16 == value)
    }

    #[must_use]
    pub const fn signature_len(self) -> usize {
        match self {
            Self::Hybrid => SIGNATURE,
            Self::Root => ROOT_SIGNATURE,
        }
    }

    #[must_use]
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::Hybrid => PUBLIC_KEY,
            Self::Root => ROOT_PUBLIC_KEY,
        }
    }
}

/// A public key read from its key record: the suite as a little-endian
/// `u16`, then the public keys of its algorithms in the suite's order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicKey<'a> {
    record: &'a [u8],
    suite: Suite,
    keys: &'a [u8],
}

impl<'a> PublicKey<'a> {
    /// Reads a key record; a suite this base does not know is refused.
    pub fn read(record: &'a [u8]) -> Result<Self, Error> {
        let (suite, keys) = record.split_first_chunk().ok_or(Error::Short)?;
        let suite = u16::from_le_bytes(*suite);
        let suite = Suite::from_u16(suite).ok_or(Error::UnknownSuite)?;
        if keys.len() != suite.public_key_len() {
            return Err(Error::KeyLength);
        }
        Ok(Self {
            record,
            suite,
            keys,
        })
    }

    #[must_use]
    pub const fn suite(&self) -> Suite {
        self.suite
    }

    /// The SHA-512 of `adkos-key-1 ‖ 0x00 ‖ key record`.
    #[must_use]
    pub fn id(&self) -> [u8; KEY_ID] {
        let mut hash = adkos_sign::Sha512::default();
        hash.update(KEY_DOMAIN);
        hash.update(self.record);
        hash.finish()
    }

    /// Whether the two keys share the key of any algorithm, so that a role
    /// can refuse one key listed twice under two identifiers.
    #[must_use]
    pub fn shares_part_with(&self, other: &Self) -> bool {
        let parts = |key: &Self| {
            [
                key.keys.get(..CLASSIC_KEY),
                key.keys.get(CLASSIC_KEY..PUBLIC_KEY),
                key.keys
                    .get(PUBLIC_KEY..)
                    .filter(|hashed| !hashed.is_empty()),
            ]
        };
        parts(self)
            .into_iter()
            .zip(parts(other))
            .any(|(mine, theirs)| mine.is_some() && mine == theirs)
    }

    pub(super) fn verify(&self, kind: Kind, root: &[u8], signature: &[u8]) -> bool {
        let mut buffer = [0; MAX_DOMAIN + MAX_ROOT];
        let Ok(message) = message(kind, root, &mut buffer) else {
            return false;
        };
        match self.suite {
            Suite::Hybrid => match (self.keys.try_into(), signature.try_into()) {
                (Ok(key), Ok(signature)) => adkos_sign::verify(key, message, signature),
                _ => false,
            },
            Suite::Root => match (self.keys.try_into(), signature.try_into()) {
                (Ok(key), Ok(signature)) => adkos_sign::root_verify(key, message, signature),
                _ => false,
            },
        }
    }
}
