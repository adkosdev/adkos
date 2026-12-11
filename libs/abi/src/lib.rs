#![no_std]
#![forbid(unsafe_code)]

pub const VERSION: u64 = 21;
pub const MAX_SHARED_PAGES: u64 = 256;
pub const MAX_MAPPINGS: usize = 64;
pub const FOREVER: u64 = u64::MAX;
pub const MAX_DMA_PAGES: u64 = 16;
pub const MAX_ALLOCATION_PAGES: u64 = 1024;
pub const MAX_MESSAGE: usize = 4096;
pub const NO_HANDLE: u64 = u64::MAX;
pub const MAX_IMAGE: u64 = 1 << 20;
pub const PROGRAM_DOMAIN: &[u8] = b"adkos-program-1\0";

pub mod call {
    pub const EXIT: u64 = 0;
    pub const WRITE: u64 = 1;
    pub const DUPLICATE: u64 = 2;
    pub const CLOSE: u64 = 3;
    pub const VERSION: u64 = 4;
    pub const SEND: u64 = 5;
    pub const RECEIVE: u64 = 6;
    pub const YIELD: u64 = 7;
    pub const MAP: u64 = 8;
    pub const DESCRIBE: u64 = 9;
    pub const PORT_IN: u64 = 10;
    pub const PORT_OUT: u64 = 11;
    pub const QUERY: u64 = 12;
    pub const CLOCK: u64 = 13;
    pub const ENTROPY: u64 = 14;
    pub const ALLOCATE: u64 = 15;
    pub const WAIT: u64 = 16;
    pub const SHARE: u64 = 17;
    pub const SPAWN: u64 = 18;
    pub const LOAD: u64 = 19;
    pub const CHANNEL: u64 = 20;
    pub const KILL: u64 = 21;
    pub const QUEUE: u64 = 22;
    pub const SUBMIT: u64 = 23;
    pub const PRESSURE: u64 = 24;
    pub const FREE: u64 = 25;
    pub const FILL: u64 = 26;
    /// Copies bytes of a boot record from an offset, or through a DMA handle the
    /// address of a blocked DMA (at least 8 bytes, the offset ignored); see
    /// `adkos_user::read_record` and `adkos_user::blocked_dma`.
    pub const READ: u64 = 27;
    /// Unmaps the shared memory the caller mapped at an address (the start
    /// `MAP` returned), or the range a mapping left reserved when its handle
    /// expired, so that it counts no more against `MAX_MAPPINGS`; the memory's
    /// frames are freed once no handle or mapping refers to them. Any other
    /// address is `BadAddress`. Dropping `adkos_user::Shared` calls it.
    /// Numbers 28 and 29 are reserved (`docs/roadmap.md`).
    pub const UNMAP: u64 = 30;
    /// Prototype: sends a message with up to `MAX_HANDLES` handles,
    /// `[channel, address, len | count << 32, handles address]`, all or
    /// nothing.
    pub const SEND_MANY: u64 = 31;
    /// Prototype: receives a message and its handles,
    /// `[channel, address, capacity | handle capacity << 32, handles
    /// address]`, answering `len | count << 32`. When either does not fit
    /// it answers `NoMemory`, keeps the message and writes `len | count <<
    /// 32` at the handles address.
    pub const RECEIVE_MANY: u64 = 32;
    /// Prototype: drops the message at the head of a channel's inbox and
    /// closes the handles it carried, `[channel]`.
    pub const DISCARD: u64 = 33;
    /// Prototype: starts a third-party program a verifier vouches for,
    /// `[endorser, address, len, options]`, where the `len` bytes at
    /// `address` are the image followed by the SHA-512 the verifier checked.
    /// The kernel hashes its own copy and refuses any difference.
    pub const ENDORSE: u64 = 34;
}

/// Prototype: the most handles one message moves.
pub const MAX_HANDLES: usize = 16;

/// Memory pressure levels, read from a pressure handle.
pub mod pressure {
    pub const NONE: u64 = 0;
    /// The process used three quarters of its budget, or free memory is below four times the kernel reserve.
    pub const LOW: u64 = 1;
    /// The process used fifteen sixteenths of its budget, or free memory is below twice the kernel reserve.
    pub const CRITICAL: u64 = 2;
}

pub mod queue {
    pub const SLOTS: u64 = 32;
    pub const HEADER_WORDS: usize = 4;
    pub const ENTRY_WORDS: usize = 6;
    pub const SUBMISSIONS: u64 = 8;
    pub const COMPLETIONS: u64 = SUBMISSIONS + SLOTS * ENTRY_WORDS as u64;
    pub const WORDS: usize = 512;
}

pub mod rights {
    pub const WRITE: u64 = 1;
    pub const READ: u64 = 2;
    pub const DUPLICATE: u64 = 4;
    pub const TRANSFER: u64 = 8;
    pub const MAP: u64 = 16;
    pub const ALL: u64 = 31;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum Error {
    BadCall = 1,
    BadHandle = 2,
    AccessDenied = 3,
    BadAddress = 4,
    WouldBlock = 5,
    PeerClosed = 6,
    WrongObject = 7,
    NoMemory = 8,
    NotFound = 9,
    TimedOut = 10,
}

impl Error {
    const ALL: [Self; 10] = [
        Self::BadCall,
        Self::BadHandle,
        Self::AccessDenied,
        Self::BadAddress,
        Self::WouldBlock,
        Self::PeerClosed,
        Self::WrongObject,
        Self::NoMemory,
        Self::NotFound,
        Self::TimedOut,
    ];

    #[must_use]
    pub const fn code(self) -> u64 {
        (self as u64).wrapping_neg()
    }

    pub fn decode(value: u64) -> Result<u64, Self> {
        match Self::ALL.iter().find(|error| error.code() == value) {
            Some(&error) => Err(error),
            None => Ok(value),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Quota {
    pub pages: u64,
    pub handles: u64,
    pub messages: u64,
    pub programs: u64,
}

pub mod process {
    use super::Quota;

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct Launch {
        pub arguments: (u64, u64),
        pub handles: (u64, u64),
        pub quota: Quota,
    }

    impl Launch {
        pub const SIZE: usize = 64;

        #[must_use]
        pub const fn words(self) -> [u64; 8] {
            let Quota {
                pages,
                handles,
                messages,
                programs,
            } = self.quota;
            [
                self.arguments.0,
                self.arguments.1,
                self.handles.0,
                self.handles.1,
                pages,
                handles,
                messages,
                programs,
            ]
        }

        #[must_use]
        pub fn decode(bytes: &[u8]) -> Option<Self> {
            let word = |index: usize| {
                Some(u64::from_le_bytes(
                    bytes.chunks_exact(8).nth(index)?.try_into().ok()?,
                ))
            };
            Some(Self {
                arguments: (word(0)?, word(1)?),
                handles: (word(2)?, word(3)?),
                quota: Quota {
                    pages: word(4)?,
                    handles: word(5)?,
                    messages: word(6)?,
                    programs: word(7)?,
                },
            })
        }
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Start {
        pub parent: u32,
        pub arguments: u32,
    }

    impl Start {
        #[must_use]
        pub const fn word(self) -> u64 {
            self.parent as u64 | (self.arguments as u64) << 32
        }

        #[must_use]
        pub fn decode(word: u64) -> Self {
            let [low, high] = [word & u64::from(u32::MAX), word >> 32]
                .map(|half| u32::try_from(half).unwrap_or_default());
            Self {
                parent: low,
                arguments: high,
            }
        }
    }
}

pub mod display {
    pub const RGB: u64 = 1;
    pub const BGR: u64 = 2;
    pub const FIELDS: usize = 4;
}

#[cfg(test)]
mod tests;
