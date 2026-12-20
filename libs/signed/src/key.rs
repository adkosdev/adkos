//! Public keys as their key record holds them, and the identifier that
//! names a key in an envelope.
//!
//! Attack: `fuzz signed_envelope`

use adkos_sign::{PUBLIC_KEY, ROOT_PUBLIC_KEY, ROOT_SIGNATURE, SIGNATURE};

use super::{Error, Kind, MAX_DOMAIN, MAX_ROOT, message};

/// Bytes in a key identifier: a SHA-512.
pub const KEY_ID: usize = 64;
const KEY_DOMAIN: &[u8] = b"adkos-key-1\0";
const CLASSIC_KEY: usize = 32;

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

    /// Bytes of a signature of this suite.
    #[must_use]
    pub const fn signature_len(self) -> usize {
        match self {
            Self::Hybrid => SIGNATURE,
            Self::Root => ROOT_SIGNATURE,
        }
    }

    /// Bytes of a public key of this suite, after the suite in its record.
    #[must_use]
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::Hybrid => PUBLIC_KEY,
            Self::Root => ROOT_PUBLIC_KEY,
        }
    }
}

/// A public key read from its key record: the suite as a little-endian
/// `u16`, then the public keys of its algorithms in the order Ed25519,
/// ML-DSA-65, SLH-DSA.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicKey<'a> {
    record: &'a [u8],
    suite: Suite,
    keys: &'a [u8],
}

impl<'a> PublicKey<'a> {
    /// Reads a key record; a suite this base does not know is refused.
    pub fn read(record: &'a [u8]) -> Result<Self, Error> {
        let suite = adkos_bytes::Fields::new(record)
            .u16_le(0)
            .ok_or(Error::Short)?;
        let keys = record.get(2..).ok_or(Error::Short)?;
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

    /// Whether the two keys share the key of any algorithm, as one key
    /// listed under two identifiers, or a root key and its hybrid part do.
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

/// The keys a policy names as signers (a role, the owners, a publisher), no
/// two of which share an algorithm's key. Otherwise one signer could count
/// twice: a mirror can cut the hybrid part out of a root signature and offer
/// it for a hybrid key made of the root key's hybrid part.
#[derive(Debug, Clone, Copy)]
pub struct Signers<'k, 'a> {
    keys: &'k [PublicKey<'a>],
}

impl<'k, 'a> Signers<'k, 'a> {
    pub fn new(keys: &'k [PublicKey<'a>]) -> Result<Self, Error> {
        for (index, key) in keys.iter().enumerate() {
            let later = keys.get(index.saturating_add(1)..).unwrap_or_default();
            if later.iter().any(|other| key.shares_part_with(other)) {
                return Err(Error::SharedKey);
            }
        }
        Ok(Self { keys })
    }

    #[must_use]
    pub const fn keys(&self) -> &'k [PublicKey<'a>] {
        self.keys
    }
}
