//! Attack: `mutants libs/abi/src/lib.rs`

#![no_std]
#![forbid(unsafe_code)]

pub const VERSION: u64 = 22;
pub const MAX_SHARED_PAGES: u64 = 256;
pub const MAX_MAPPINGS: usize = 64;
pub const FOREVER: u64 = u64::MAX;
pub const MAX_DMA_PAGES: u64 = 16;
pub const MAX_ALLOCATION_PAGES: u64 = 1024;
pub const MAX_MESSAGE: usize = 4096;
/// Stands where a handle may be absent. It lies just below the error
/// range, so that it is never taken for an error, and no handle ever has
/// this value.
pub const NO_HANDLE: u64 = ERROR_CODES.wrapping_add(1).wrapping_neg();
/// Results from `ERROR_CODES.wrapping_neg()` to `u64::MAX` (−4095 to −1) are
/// always errors: no call returns a value there, and a code a program does
/// not know is still an error, [`Error::Unknown`], never a value.
pub const ERROR_CODES: u64 = 4095;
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
}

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

/// Why a call failed. A call returns the error as `-code`, a `u64` in the
/// error range (see [`ERROR_CODES`]). Codes are only added, and a code
/// never changes its meaning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
#[repr(u64)]
pub enum Error {
    /// The call number, an argument or a reserved field is not valid.
    BadCall = 1,
    /// The handle is not one the caller holds.
    BadHandle = 2,
    /// The handle lacks a right the call needs.
    AccessDenied = 3,
    /// An address or length lies outside the caller's memory.
    BadAddress = 4,
    /// The call would have to wait, and the caller asked not to.
    WouldBlock = 5,
    /// The other end of the channel is closed.
    PeerClosed = 6,
    /// The handle names an object of another kind.
    WrongObject = 7,
    /// A quota or the system's memory is used up.
    NoMemory = 8,
    /// What was asked for does not exist.
    NotFound = 9,
    /// The time limit passed first.
    TimedOut = 10,
    /// A code in the error range that this build does not know, from a
    /// newer kernel. The kernel never returns it.
    Unknown = ERROR_CODES,
}

impl Error {
    const ALL: [Self; 11] = [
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
        Self::Unknown,
    ];

    #[must_use]
    pub const fn code(self) -> u64 {
        (self as u64).wrapping_neg()
    }

    /// A call's result as its value, or the error it carries.
    pub fn decode(value: u64) -> Result<u64, Self> {
        if value < ERROR_CODES.wrapping_neg() {
            return Ok(value);
        }
        Err(Self::ALL
            .into_iter()
            .find(|error| error.code() == value)
            .unwrap_or(Self::Unknown))
    }

    /// What a caller can do about the error, for a person or a tool that
    /// reads it.
    #[must_use]
    pub const fn advice(self) -> &'static str {
        match self {
            Self::BadCall => "check the call's number and arguments, and leave unused ones zero",
            Self::BadHandle => "use a handle this process holds and has not closed",
            Self::AccessDenied => "ask for a handle with the right the call needs",
            Self::BadAddress => "pass memory the process owns, with a length that fits in it",
            Self::WouldBlock => "wait for the handle to be ready, then try again",
            Self::PeerClosed => "open a new channel; the other end is gone",
            Self::WrongObject => "pass a handle to the kind of object the call takes",
            Self::NoMemory => "free memory or handles, or ask for a larger quota",
            Self::NotFound => "check the name or index asked for",
            Self::TimedOut => "try again with a longer time limit",
            Self::Unknown => "update the program: the system is newer than it",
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
            let fields = adkos_bytes::Fields::new(bytes);
            let word = |index: usize| fields.u64_le(index.checked_mul(8)?);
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
