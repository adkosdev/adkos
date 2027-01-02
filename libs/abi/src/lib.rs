//! Attack: `mutants libs/abi/src/lib.rs`

#![no_std]
#![forbid(unsafe_code)]

pub const VERSION: u64 = 41;
/// Memory is counted in bytes, always a multiple of this: another size is
/// `BadAddress` as an argument and `BadCall` in options, and is never
/// rounded, since a program that grows or frees a block computes where it
/// ends. Only [`DmaOptions`] take any size. It is the page of an `x86_64`
/// CPU; those of other architectures may be larger, so no program may take it
/// for 4 KiB.
pub const PAGE: u64 = 4096;
/// The most bytes of one shared memory object.
pub const MAX_SHARED: u64 = 2 << 20;
pub const MAX_MAPPINGS: usize = 64;
/// The most messages one sender keeps queued in one direction of a
/// channel. A peer that reads slowly then holds at most this many of the
/// sender's message quota, the sender's other channels keep working, and a
/// sender that floods an end shared with others leaves them their own room.
/// After the first message, another is queued there only while the sender may
/// send more than it has queued on all its channels.
pub const CHANNEL_DEPTH: usize = 16;
/// The messages each service the kernel starts may have sent and not yet
/// received, over all its channels. One that lends none always has a message
/// for each channel that holds none, whatever the others leave unread
/// ([`CHANNEL_DEPTH`]), with at most half as many channels, counting those it
/// closed while their messages were unread.
pub const SERVICE_MESSAGES: usize = 256;
/// The handles each service the kernel starts may hold at once.
pub const SERVICE_HANDLES: usize = 1024;
pub const FOREVER: u64 = u64::MAX;
/// The most bytes of a DMA buffer, but for one of [`LARGE_DMA`].
pub const MAX_DMA: u64 = 64 << 10;
/// The one size of DMA buffer past [`MAX_DMA`], for a pool a driver keeps,
/// which the kernel maps with one entry where it can.
pub const LARGE_DMA: u64 = 2 << 20;
/// The most bytes one `ALLOCATE` maps or one `FREE` gives back.
pub const MAX_ALLOCATION: u64 = 4 << 20;
pub const MAX_MESSAGE: usize = 4096;
/// The most handles one message carries.
pub const MAX_MESSAGE_HANDLES: usize = 16;
/// Stands where a handle may be absent, such as the place of one that expired
/// on its way in a message. It lies just below the error
/// range, so that it is never taken for an error, and no handle ever has
/// this value.
pub const NO_HANDLE: u64 = MAX_ERROR_CODE.wrapping_neg() - 1;
/// Results from `MAX_ERROR_CODE.wrapping_neg()` to `u64::MAX` (−4095 to −1)
/// are always errors: no call returns a value there, and a code a program
/// does not know is still an error, [`Error::Unknown`], never a value.
pub const MAX_ERROR_CODE: u64 = 4095;
pub const MAX_IMAGE: u64 = 1 << 20;
/// The bytes of its device's configuration space a driver reads through
/// its config record: the standard header and its capability list.
pub const CONFIG_BYTES: usize = 256;
pub const PROGRAM_DOMAIN: &[u8] = b"adkos-program-1\0";

/// The number of each architecture, the same wherever one is named. Numbers
/// are only added.
pub mod architecture {
    pub const X86_64: u64 = 1;
    pub const AARCH64: u64 = 2;
    pub const RISCV64: u64 = 3;
}

/// The numbers of the system calls: those every architecture has count from
/// zero, and those only one has from [`own`](call::own). 10 and 11 are
/// retired and never used again, and 36 and 37 are reserved.
pub mod call {
    pub const EXIT: u64 = 0;
    pub const WRITE: u64 = 1;
    /// Makes another handle to the same object, with no more rights and no
    /// later end. A channel's end has one holder, so it is never copied,
    /// whatever its rights: two holders would take each other's messages.
    pub const DUPLICATE: u64 = 2;
    pub const CLOSE: u64 = 3;
    pub const VERSION: u64 = 4;
    /// Sends a message through a channel: the bytes at the second argument
    /// and the handles listed at the fourth, as many of each as the third
    /// says ([`message::word`](super::message::word)). A message with no
    /// handles has 0 for their list. All of it is sent or nothing is: on any
    /// error the sender keeps every handle. Each needs the transfer right,
    /// none is listed twice, and a channel never carries the handle it is
    /// sent through. Until the message is received or discarded its handles
    /// count in the sender's quota.
    pub const SEND: u64 = 5;
    /// Takes the next message, its bytes to the second argument and its new
    /// handles to the list at the fourth; the third says the room for each
    /// ([`message::word`](super::message::word)), and with none for handles
    /// the list is 0. The low half of the result is the word of what came.
    /// A message that does not fit, there or in the receiver's handle quota,
    /// fails with `NoMemory`, which does not tell these apart, and stays
    /// first. [`NO_HANDLE`](super::NO_HANDLE)
    /// takes the place of a handle that expired on its way, so the others
    /// keep theirs. The high half has the protocol rights (`rights::PROTOCOL`) of
    /// the handle it was sent through, as they were then, so a server knows
    /// what each message may ask for; they are zero from a process or a
    /// pressure handle.
    pub const RECEIVE: u64 = 6;
    pub const YIELD: u64 = 7;
    /// Maps the object behind a handle; the fourth argument names the kind
    /// expected there (`map`), and another kind is `WrongObject`. The second
    /// is the address of the options of DMA memory (`DmaOptions`), and the
    /// third is where the size of registers or of shared memory goes, in
    /// bytes, or the address a device uses for DMA memory. Where the object
    /// needs neither, it must be zero, or the call fails with `BadCall`.
    pub const MAP: u64 = 8;
    /// Writes at the second argument what the first is, and returns how many
    /// bytes that took: the [`super::display::FIELDS`] words of a display, or
    /// who vouched for the program of a process, as [`super::endorsed`] says.
    /// The third says how many there is room for: too few is `NoMemory`, and
    /// nothing is written.
    pub const DESCRIBE: u64 = 9;
    pub const QUERY: u64 = 12;
    pub const CLOCK: u64 = 13;
    pub const ENTROPY: u64 = 14;
    /// Maps as many zeroed bytes as the first argument says and returns their
    /// address. The second is 0 for a place of its own, or the address where
    /// memory of an earlier call ends, to grow it: the bytes go right after
    /// it, or the call fails with `NoMemory` when that place is taken. A block
    /// of more than `MAX_ALLOCATION` is made this way, one bounded call
    /// at a time.
    pub const ALLOCATE: u64 = 15;
    /// Waits on the handles listed at the first argument, as many as the second
    /// says, until the time of the third. With none, the address is not read.
    pub const WAIT: u64 = 16;
    /// Makes shared memory of as many zeroed bytes as the argument says, up
    /// to `MAX_SHARED`, and returns its handle.
    pub const SHARE: u64 = 17;
    pub const SPAWN: u64 = 18;
    pub const LOAD: u64 = 19;
    pub const CHANNEL: u64 = 20;
    pub const KILL: u64 = 21;
    pub const QUEUE: u64 = 22;
    pub const SUBMIT: u64 = 23;
    pub const PRESSURE: u64 = 24;
    /// Gives back memory of one `ALLOCATE`, all or a piece: its address, then
    /// its bytes.
    pub const FREE: u64 = 25;
    pub const FILL: u64 = 26;
    /// Copies bytes of a boot record from an offset, or through a DMA handle the
    /// address of a blocked DMA, into at least 8 bytes; the offset is not read
    /// there and must be zero, or the call fails with `BadCall`. See
    /// `adkos::read_record` and `adkos::blocked_dma`.
    pub const READ: u64 = 27;
    /// Unmaps the shared memory the caller mapped at an address (the start
    /// `MAP` returned), or the range a mapping left reserved when its handle
    /// expired, so that it counts no more against `MAX_MAPPINGS`; the memory's
    /// frames are freed once no handle or mapping refers to them. Any other
    /// address is `BadAddress`. Dropping `adkos::Shared` calls it.
    /// Numbers 28 and 29 are reserved (`docs/roadmap.md`).
    pub const UNMAP: u64 = 30;
    /// Leaves a handle with the rights of the second argument, all of which it
    /// must have, until the time of the third at the latest. It needs no
    /// right, and works on what cannot be copied, such as the end of a
    /// channel: a program narrows its end before it hands it on. What was
    /// mapped or sent through the handle before stays as it was, and so do
    /// its copies: this revokes nothing.
    pub const NARROW: u64 = 31;
    /// Drops the next message of a channel unread and closes its handles, so
    /// one the receiver has no room for never holds back those behind it.
    pub const DISCARD: u64 = 32;
    /// Sets the most handles a message to this end of a channel may bring,
    /// up to `MAX_MESSAGE_HANDLES`, which is what a new channel takes: a
    /// `SEND` with more fails with `AccessDenied` and keeps them all. It needs
    /// the read right, so only who receives decides, stays when the end
    /// changes hands, and leaves what was sent before as it was.
    pub const ADMIT: u64 = 33;
    /// Makes shared memory read-only for good, for every handle to it, so who
    /// receives it can demand memory nobody writes any more (`map::SEALED`).
    /// Only the process that made the memory seals it, or the parent that
    /// answers for it once that process ended, through a handle with the write
    /// right; while any process has it mapped to write the call is
    /// `WouldBlock`, and nothing says when that ends: the peer does, or the
    /// maker gives up. Sealing it again changes nothing.
    pub const SEAL: u64 = 34;
    /// Starts a program that is not the project's, like `LOAD`, for who holds
    /// the endorser: the verifier, which checked its package. The second
    /// argument is shared memory, sealed (`SEAL`), which holds the image and,
    /// right after it, the SHA-512 the package gives for it; the third is the
    /// length of both. The kernel hashes the image and refuses another hash
    /// with `AccessDenied`, as it does memory still open to writes or a handle
    /// to it without the read right. While it reads, the memory takes one of
    /// the caller's mappings and their page tables. `DESCRIBE`
    /// tells such a program from the project's ([`super::endorsed`]).
    pub const ENDORSE: u64 = 35;
    /// Says that the interrupt of the handle, which a wait gave, was served.
    /// Until then it is not given again; one that arrived meanwhile is given
    /// by the next wait, and several as one. `NotFound` if none is being
    /// served.
    pub const CONFIRM: u64 = 38;
    /// Makes a wait set, which remembers what its maker waits for, so that
    /// waiting costs by what happened and not by how much is watched
    /// ([`super::wait_set`]). Its handle is never copied or handed on.
    pub const WAIT_SET: u64 = 39;
    /// Adds to the wait set of the first argument what the
    /// [`super::wait_set::Registration`] at the second asks for, and returns
    /// a number that names it, never zero and never given again by that set.
    /// A source that is ready already is reported at once. Each registration
    /// takes one handle of the caller's quota, of which at most
    /// [`super::wait_set::MAX_WATCHES`] watch one source, and ends, without an event,
    /// with its handle, with its set, which a restart of its program ends, or
    /// when `NARROW` takes away a right it needs.
    pub const REGISTER: u64 = 40;
    /// Ends the registration of the second argument, and drops what it had
    /// still to report. An interrupt it did not report comes with the next
    /// wait for its line.
    pub const UNREGISTER: u64 = 41;
    /// Writes the events of a wait set at the second argument, as
    /// [`super::wait_set::Event`] words, and returns how many; it waits for
    /// the first until the time of the fourth. The low half of the third is
    /// how many fit, of which at most [`super::wait_set::MAX_EVENTS`] are
    /// written; its high half is reserved.
    pub const COLLECT: u64 = 42;

    /// Every call that works without a handle. Each acts on the caller, what it
    /// takes counts in the caller's quota, and it names no other process:
    /// `EXIT` tells the parent the caller's code, and `CLOCK` and `ENTROPY`
    /// read what every program may.
    /// `WAIT` needs none to wait only for a time, and `PRESSURE` none to ask
    /// about the caller. Any other call fails without one, so what a program
    /// can reach is what it was given: a call added here is a power every
    /// program gets.
    pub const WITHOUT_HANDLE: &[u64] = &[
        EXIT, YIELD, VERSION, QUEUE, SUBMIT, CLOCK, ENTROPY, CHANNEL, SHARE, ALLOCATE, FREE, UNMAP,
        WAIT, PRESSURE, WAIT_SET,
    ];

    /// The first number of the calls only `architecture` has
    /// ([`super::architecture`]). On any other they are `BadCall`.
    #[must_use]
    pub const fn own(architecture: u64) -> u64 {
        (architecture << 16).saturating_add(0x8000_0000)
    }

    /// Reads a port of the range behind a handle: its offset there and the
    /// width in bytes, 1, 2 or 4.
    pub const PORT_IN: u64 = own(super::architecture::X86_64);
    /// Writes one: its offset, the value and the width.
    pub const PORT_OUT: u64 = PORT_IN + 1;

    /// How many of the four argument words call `number` reads. The rest are
    /// reserved and must be zero, or the call fails with `BadCall`, so a
    /// later level can give them a meaning without an older kernel saying
    /// yes to what it did not do. An unknown number reads all four.
    #[must_use]
    pub const fn arguments(number: u64) -> usize {
        match number {
            YIELD | VERSION | CLOCK | CHANNEL | SUBMIT | WAIT_SET => 0,
            EXIT | CLOSE | DISCARD | SEAL | UNMAP | SHARE | KILL | PRESSURE | QUEUE | CONFIRM => 1,
            ADMIT | ENTROPY | ALLOCATE | FREE | REGISTER | UNREGISTER => 2,
            WRITE | DESCRIBE | DUPLICATE | NARROW | PORT_IN | WAIT => 3,
            _ => 4,
        }
    }

    /// Whether every argument word past those call `number` reads is zero.
    #[must_use]
    pub fn unused_are_zero(number: u64, arguments: &[u64; 4]) -> bool {
        arguments
            .get(self::arguments(number)..)
            .unwrap_or_default()
            .iter()
            .all(|word| *word == 0)
    }
}

/// The word that says how much a message holds, or how much there is room
/// for: bytes in bits 0 to 12, handles in bits 14 to 18. The other bits are
/// reserved and zero.
pub mod message {
    use super::MAX_MESSAGE_HANDLES;

    const BYTES: u64 = 0x1fff;
    const HANDLES: u64 = 0x1f;
    const HANDLES_AT: u32 = 14;
    /// The largest word there is.
    pub(crate) const LARGEST: u64 = (HANDLES << HANDLES_AT) + BYTES;

    /// The word for `bytes` bytes and `handles` handles. A count too large
    /// for its bits becomes the largest they hold, which the kernel refuses
    /// in a message.
    #[must_use]
    pub const fn word(bytes: usize, handles: usize) -> u64 {
        let handles = at_most(HANDLES, handles);
        (handles << HANDLES_AT).saturating_add(at_most(BYTES, bytes))
    }

    /// `count`, or `mask` when `count` has a bit that `mask` lacks.
    const fn at_most(mask: u64, count: usize) -> u64 {
        if count as u64 & !mask == 0 {
            count as u64
        } else {
            mask
        }
    }

    /// The bytes and handles `word` counts, or `None` if it has a reserved
    /// bit or more handles than a message carries.
    #[must_use]
    pub fn counts(word: u64) -> Option<(usize, usize)> {
        if word & !BYTES & !(HANDLES << HANDLES_AT) != 0 {
            return None;
        }
        let bytes = usize::try_from(word & BYTES).ok()?;
        let handles = usize::try_from(word >> HANDLES_AT).ok()?;
        (handles <= MAX_MESSAGE_HANDLES).then_some((bytes, handles))
    }
}

/// Memory pressure levels, read from a pressure handle. They follow only the
/// process's own use, never the free memory of the system.
pub mod pressure {
    pub const NONE: u64 = 0;
    /// The process used three quarters of its budget or of its page tables.
    pub const LOW: u64 = 1;
    /// The process used fifteen sixteenths of its budget or of its page tables.
    pub const CRITICAL: u64 = 2;
}

/// The call queue, a page of 64-bit little-endian words: a header, the
/// submissions, then the completions. Each index in the header counts
/// entries and wraps at 2^64; an entry lies at its index modulo
/// [`queue::SLOTS`]. Only one side ever writes each index.
pub mod queue {
    pub const SLOTS: u64 = 32;
    /// The words of the header. Those past the four indices are reserved and
    /// must be zero, or `SUBMIT` fails with `BadCall`.
    pub const HEADER_WORDS: usize = 8;
    /// How many calls the program has submitted; the program writes it.
    pub const SUBMITTED: u64 = 0;
    /// How many of them the kernel has taken; the kernel writes it.
    pub const TAKEN: u64 = 1;
    /// How many results the kernel has given; the kernel writes it.
    pub const COMPLETED: u64 = 2;
    /// How many of them the program has read; the program writes it.
    pub const READ: u64 = 3;
    pub const ENTRY_WORDS: usize = 6;
    pub const SUBMISSIONS: u64 = HEADER_WORDS as u64;
    pub const COMPLETIONS: u64 = SUBMISSIONS + SLOTS * ENTRY_WORDS as u64;
    pub const WORDS: usize = 512;
}

/// What a handle lets its holder do. The low half are the kernel's rights,
/// which mean the same on every object that has them; the high half belongs
/// to the protocol spoken over a channel. The kernel keeps and narrows both
/// alike, but never reads the high half: it only hands it to the receiver.
/// Who makes a channel has every protocol right on both ends, so those of a
/// message mean something only to a receiver that made the channel itself.
pub mod rights {
    /// `RECEIVE` returns a message word and these rights in one word, which
    /// must not reach the error range.
    const _: () = assert!(PROTOCOL + super::message::LARGEST < super::NO_HANDLE);

    pub const WRITE: u64 = 1;
    pub const READ: u64 = 2;
    pub const DUPLICATE: u64 = 4;
    pub const TRANSFER: u64 = 8;
    pub const MAP: u64 = 16;
    /// Every right of the kernel's half that a call gives without being asked
    /// for it by name. It never grows: a right added later comes only from a
    /// new call or option, so no program gains a power it does not know.
    pub const ALL: u64 = 31;
    /// To read and write the memory and threads of a process, which `WRITE`
    /// (to end it) does not give. No call gives this yet. A handle that has it
    /// can neither be duplicated nor sent, whatever other rights it was given.
    pub const DEBUG: u64 = 32;
    /// The half each protocol gives its own meaning. A channel's first
    /// handles have all of it.
    pub const PROTOCOL: u64 = 0xffff_ffff << 32;
}

/// Why a call failed. A call returns the error as `-code`, a `u64` in the
/// error range (see [`MAX_ERROR_CODE`]). Once the ABI is frozen, codes are
/// only added and a code never changes its meaning (`docs/naming.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
#[repr(u64)]
pub enum Error {
    /// The call number, an argument or a reserved field is not valid.
    BadCall = 1,
    /// The handle is not one the caller holds.
    BadHandle = 2,
    /// The handle lacks a right the call needs, or the call is not allowed
    /// on it, such as sending a channel through itself, sending more handles
    /// than the other end takes or launching an image whose signature does
    /// not verify.
    AccessDenied = 3,
    /// An address, length or width lies outside what the call accepts.
    BadAddress = 4,
    /// The call cannot finish now: nothing has arrived yet, the channel or
    /// the sender's message quota is full, one of its messages waits on this
    /// channel and it has no more left to send than it has waiting, or
    /// someone still has the memory to seal mapped to write.
    WouldBlock = 5,
    /// The other end is gone: a closed channel, or a process that ended.
    PeerClosed = 6,
    /// The handle names an object of another kind.
    WrongObject = 7,
    /// A quota or the system's memory is used up, or there is less room than
    /// the next message needs.
    NoMemory = 8,
    /// What was asked for does not exist.
    NotFound = 9,
    /// The time limit passed first.
    TimedOut = 10,
    /// A code in the error range that this build does not know, from a
    /// newer kernel; the code itself is not kept. The kernel never returns
    /// this one.
    Unknown = MAX_ERROR_CODE,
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
        if value < MAX_ERROR_CODE.wrapping_neg() {
            return Ok(value);
        }
        Err(Self::ALL
            .into_iter()
            .find(|error| error.code() == value)
            .unwrap_or(Self::Unknown))
    }

    /// What a caller can usually do about the error, for a person, a shell
    /// or a tool that writes programs. The call's own documentation names
    /// the exact cause.
    #[must_use]
    pub const fn advice(self) -> &'static str {
        match self {
            Self::BadCall => "check the call's number and arguments, and leave unused ones zero",
            Self::BadHandle => "use a handle this process holds and has not closed",
            Self::AccessDenied => {
                "use a handle with the rights the call needs, on an object it allows"
            }
            Self::BadAddress => {
                "pass memory the process owns, with a length or width the call takes"
            }
            Self::WouldBlock => {
                "wait until the channel is ready, or the peer unmaps the memory, then try again"
            }
            Self::PeerClosed => "the other end is gone: drop the handle and start over",
            Self::WrongObject => "pass a handle to the kind of object the call takes",
            Self::NoMemory => {
                "free memory or handles, ask for a larger quota, or receive into a larger buffer"
            }
            Self::NotFound => "check the name, index or device asked for",
            Self::TimedOut => "try again later or with a longer time limit",
            Self::Unknown => "update the program: the system is newer than it",
        }
    }
}

impl core::fmt::Display for Error {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(formatter, "{self:?}: {}", self.advice())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Quota {
    /// Bytes, a multiple of [`PAGE`]; 0 for the kernel's choice.
    pub memory: u64,
    pub handles: u64,
    pub messages: u64,
    pub programs: u64,
}

/// The most bytes of options a caller may pass by pointer, their own size
/// word included. Options are little-endian words: the size of the whole
/// structure in bytes, then its fields. A caller built against an older list
/// passes fewer fields, and the missing ones read as zero; one built against
/// a newer list passes more, and the kernel refuses them unless they are zero.
pub const MAX_OPTIONS: usize = 4096;

/// The size a caller's options declare in their first eight bytes: whole
/// words, from the size word alone up to [`MAX_OPTIONS`].
pub fn options_size(first: &[u8]) -> Result<usize, Error> {
    let size = adkos_bytes::Fields::new(first)
        .u64_le(0)
        .ok_or(Error::BadAddress)?;
    usize::try_from(size)
        .ok()
        .filter(|size| (8..=MAX_OPTIONS).contains(size) && size % 8 == 0)
        .ok_or(Error::BadCall)
}

/// Reads the word at an offset of options of the size their first word
/// declares, which must be the length of `bytes`; words past the first
/// `known` bytes must be zero.
fn options(bytes: &[u8], known: usize) -> Result<impl Fn(usize) -> u64, Error> {
    let unknown = bytes.get(known..).unwrap_or_default();
    if options_size(bytes)? != bytes.len() || unknown.iter().any(|byte| *byte != 0) {
        return Err(Error::BadCall);
    }
    let fields = adkos_bytes::Fields::new(bytes);
    Ok(move |offset| fields.u64_le(offset).unwrap_or(0))
}

/// What a driver asks of a DMA buffer mapped as [`map::DMA_WITHIN`], passed
/// by pointer as [`MAX_OPTIONS`] says, with the fields in the order below.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DmaOptions {
    /// Up to [`MAX_DMA`], or [`LARGE_DMA`]; the kernel rounds it up to pages.
    pub bytes: u64,
    /// How many bits of address the device reaches, for all of the buffer: 1
    /// to 64, or 0 for 64.
    pub address_bits: u64,
    /// The part of the device's domain that is to hold the buffer: 0 for
    /// DMA without a PASID, the only one so far. It never names PASID 0.
    pub subdomain: u64,
}

impl DmaOptions {
    /// The bytes of the options this build knows, the size word included.
    pub const SIZE: usize = 32;

    #[must_use]
    pub const fn words(self) -> [u64; Self::SIZE / 8] {
        [
            Self::SIZE as u64,
            self.bytes,
            self.address_bits,
            self.subdomain,
        ]
    }

    /// Reads options of the size [`options_size`] says, all of them, and
    /// refuses with `BadCall` any value a field does not allow.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let word = options(bytes, Self::SIZE)?;
        let asked = Self {
            bytes: word(8),
            address_bits: word(16),
            subdomain: word(24),
        };
        let size = (1..=MAX_DMA).contains(&asked.bytes) || asked.bytes == LARGE_DMA;
        (size && asked.address_bits <= 64 && asked.subdomain == 0)
            .then_some(asked)
            .ok_or(Error::BadCall)
    }

    /// The last address the device reaches.
    #[must_use]
    pub const fn last_address(self) -> u64 {
        match self.address_bits {
            1..64 => (1_u64 << self.address_bits).saturating_sub(1),
            _ => u64::MAX,
        }
    }
}

pub mod process {
    use super::{Error, Quota};

    /// The options of a launch, passed by pointer as [`super::MAX_OPTIONS`]
    /// says, with the fields in the order below. The address of a list of
    /// length zero is not read.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct Launch {
        pub arguments: (u64, u64),
        pub handles: (u64, u64),
        pub quota: Quota,
    }

    impl Launch {
        /// The bytes of the options this build knows, the size word included.
        pub const SIZE: usize = 72;

        #[must_use]
        pub fn encode(self) -> [u8; Self::SIZE] {
            let Quota {
                memory,
                handles,
                messages,
                programs,
            } = self.quota;
            let words = [
                Self::SIZE as u64,
                self.arguments.0,
                self.arguments.1,
                self.handles.0,
                self.handles.1,
                memory,
                handles,
                messages,
                programs,
            ];
            let mut bytes = [0; Self::SIZE];
            for (chunk, word) in bytes.as_chunks_mut::<8>().0.iter_mut().zip(words) {
                *chunk = word.to_le_bytes();
            }
            bytes
        }

        /// Reads options as [`options_size`](super::options_size) says, all of
        /// them, and refuses with `BadCall` memory that is not whole pages.
        pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
            let word = super::options(bytes, Self::SIZE)?;
            if !word(40).is_multiple_of(super::PAGE) {
                return Err(Error::BadCall);
            }
            Ok(Self {
                arguments: (word(8), word(16)),
                handles: (word(24), word(32)),
                quota: Quota {
                    memory: word(40),
                    handles: word(48),
                    messages: word(56),
                    programs: word(64),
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

/// The kind of object `MAP`'s fourth argument expects behind its handle;
/// the call fails with `WrongObject` when the handle holds another kind, so
/// a caller that trusts what `MAP` reports about the object cannot be handed
/// a different one. `ANY` maps whatever the handle holds but DMA memory,
/// whose size only `DMA_WITHIN` brings.
pub mod map {
    pub const ANY: u64 = 0;
    pub const DISPLAY: u64 = 1;
    pub const REGISTERS: u64 = 2;
    pub const MEMORY: u64 = 4;
    /// Shared memory a peer lent, to read and write for as long as it stays
    /// mapped: a handle without the write right, or that expires, is
    /// `AccessDenied`, as using that mapping would later end the caller.
    pub const LENT: u64 = 5;
    /// Shared memory that is sealed (`call::SEAL`), to read only, for as long
    /// as it stays mapped: memory still open to writes, or a handle that
    /// expires, is `AccessDenied`. What the caller checks there cannot change
    /// before it is used.
    pub const SEALED: u64 = 6;
    /// DMA memory as [`super::DmaOptions`] ask, at the address the second
    /// argument gives. 3 and 7 are reserved.
    pub const DMA_WITHIN: u64 = 8;
}

/// What a wait set watches and what it reports.
pub mod wait_set {
    use super::Error;

    /// A message, the end of a process, a pressure level or an interrupt
    /// can be taken. An interrupt is not taken again before `CONFIRM`.
    pub const READABLE: u64 = 1;
    /// The end of a channel has room for a message, and its holder may send
    /// one more: what a `SEND` refused with `WouldBlock` waits for.
    pub const WRITABLE: u64 = 2;
    /// The other side is gone. It is reported whether asked for or not, and
    /// it lasts, so a [`LEVEL`] registration reports it until it ends.
    pub const CLOSED: u64 = 4;

    /// The most events one call writes; more stay for the next, so a call
    /// that wrote fewer than fit does not mean that nothing is left. It may
    /// grow.
    pub const MAX_EVENTS: usize = 64;

    /// The most registrations of one process that watch one source, in all
    /// its sets: whoever signals the source pays for each. An interrupt,
    /// which each set looks at itself, has no such limit. Whoever takes a
    /// message gives its sender a place to send again, and pays for each
    /// [`WRITABLE`] registration of the sender that waits for one, which its
    /// quota of handles bounds.
    pub const MAX_WATCHES: usize = 8;

    /// Reports a signal once each time it comes, until it comes again: at
    /// each message, each time a full channel has room again, whether or not
    /// a `SEND` was refused, and each time the pressure rises above the
    /// level its process last read. Several that come before a `COLLECT` are
    /// one event, and one that no longer holds then is none.
    pub const EDGE: u64 = 0;
    /// Reports a signal at every call for as long as it lasts. An interrupt
    /// does not last, so it is refused with `BadCall`: it is given once,
    /// by the first wait that reports it, and by one registration of several
    /// that watch it.
    pub const LEVEL: u64 = 1;

    /// What to watch, passed by pointer as [`super::MAX_OPTIONS`] says, with
    /// the fields in the order below.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct Registration {
        pub handle: u64,
        /// The caller's own word, given back with each event.
        pub key: u64,
        /// [`READABLE`], [`WRITABLE`] or both.
        pub signals: u64,
        /// [`EDGE`] or [`LEVEL`].
        pub mode: u64,
    }

    impl Registration {
        /// The bytes of the options this build knows, the size word included.
        pub const SIZE: usize = 40;

        #[must_use]
        pub const fn words(self) -> [u64; Self::SIZE / 8] {
            [
                Self::SIZE as u64,
                self.handle,
                self.key,
                self.signals,
                self.mode,
            ]
        }

        /// Reads options of the size [`super::options_size`] says, all of
        /// them, and refuses with `BadCall` any value a field does not allow.
        pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
            let word = super::options(bytes, Self::SIZE)?;
            let asked = Self {
                handle: word(8),
                key: word(16),
                signals: word(24),
                mode: word(32),
            };
            ((1..=READABLE | WRITABLE).contains(&asked.signals) && asked.mode <= LEVEL)
                .then_some(asked)
                .ok_or(Error::BadCall)
        }
    }

    /// One event, four little-endian words in the order below.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct Event {
        pub key: u64,
        /// What came or lasts. A program ignores the bits it does not know:
        /// later kernels may set more.
        pub signals: u64,
        /// Reserved for what a source says of itself; zero so far.
        pub value: u64,
        /// The number `REGISTER` gave, which tells an event of a registration
        /// that ended from one of the next with the same key.
        pub registration: u64,
    }

    impl Event {
        pub const WORDS: usize = 4;

        #[must_use]
        pub const fn words(self) -> [u64; Self::WORDS] {
            [self.key, self.signals, self.value, self.registration]
        }

        #[must_use]
        pub const fn decode([key, signals, value, registration]: [u64; Self::WORDS]) -> Self {
            Self {
                key,
                signals,
                value,
                registration,
            }
        }
    }
}

/// What `DESCRIBE` writes of a running process: the number of the process
/// that started it with `ENDORSE` and the SHA-512 of its image, or zeros for a
/// program of the project. Once it ended the call is `PeerClosed`.
pub mod endorsed {
    /// The bytes of the hash of an image.
    pub const HASH: usize = 64;
    /// The bytes `DESCRIBE` writes: the number in 8 little-endian bytes and the
    /// hash.
    pub const BYTES: usize = 8 + HASH;
}

pub mod display {
    pub const RGB: u64 = 1;
    pub const BGR: u64 = 2;
    pub const FIELDS: usize = 4;
}

#[cfg(test)]
mod tests;
