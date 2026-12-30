//! The wire format of every system protocol, as `docs/wire.md` specifies it.
//!
//! A message is a [`Header`] followed by a body. The body is the fields of the
//! message one after another, little-endian, with no padding: variable data
//! carries its length in front, an optional value a presence byte, a union
//! its ordinal, and a handle its index in the handles sent with the message,
//! which counts up from 0 in the order the handles appear.
//! Each value has exactly one encoding, so [`Decoder::finish`] rejects
//! anything left over, and a value decoded and encoded again gives back the
//! same bytes.
//!
//! A record is a body that travels outside a message, such as a signed
//! document: the same encoding with no handles, written with [`encode`] and
//! read with [`Ref::read`] or [`record`]; it names other records by a SHA-512, as
//! [`Ref`].
//!
//! The code that the IDL generator writes into `libs/protocols` is built on
//! [`Wire`]; nothing here allocates, panics or uses `unsafe`.
//!
//! Attack: `fuzz protocols`, `fuzz wire_echo`, `fuzz wire_hello`, `mutants libs/wire/src/lib.rs`,
//! `libs/wire/src/proofs.rs::hostile_bytes_never_break_the_decoder`
#![no_std]
#![forbid(unsafe_code)]

use core::convert::identity;
use core::fmt;
use core::marker::PhantomData;
use core::ops::RangeInclusive;

use adkos_bytes::le;

/// Version of the header layout; it only changes if the header does.
pub const VERSION: u16 = 2;
/// Bytes in a [`Header`].
pub const HEADER_SIZE: usize = 16;
/// The largest message, header included, matching the kernel's limit.
pub const MAX_MESSAGE: usize = 4096;
/// The largest body.
pub const MAX_BODY: usize = MAX_MESSAGE - HEADER_SIZE;
/// The most handles a message can carry.
pub const MAX_HANDLES: usize = 16;
/// The protocol identifier in every header of a channel that speaks a
/// third-party protocol, named by reverse domain in its `hello`. Identifiers
/// from here to `0xEFFF_FFFF` are kept for this.
pub const NAMED: u32 = 0xE000_0000;
/// The longest name of a third-party protocol.
pub const MAX_PROTOCOL_NAME: usize = 96;
/// Method ordinals from here up are the control methods of every protocol.
pub const CONTROL: u32 = 0xFFFF_0000;
/// Bytes in a [`Ref`]: a SHA-512 digest.
pub const REF_SIZE: usize = 64;

/// Why a message could not be encoded or decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The message ends before a value does.
    Short,
    /// Bytes are left after the last value.
    Trailing,
    /// The buffer is too small for the message.
    Full,
    /// Text, bytes or a list longer than its maximum.
    Long,
    /// A boolean or presence byte other than 0 or 1.
    Bool,
    /// Text that is not UTF-8.
    Utf8,
    /// An enum value or bits that the protocol does not define at this level.
    Enum,
    /// A union ordinal that the protocol does not define at this level.
    Tag,
    /// A handle index out of order or past the handles sent.
    Handle,
    /// A handle sent with the message that no field uses.
    UnusedHandle,
    /// More handles than the buffer or [`MAX_HANDLES`] allows.
    TooManyHandles,
    /// A header with another version, unknown flags or another protocol.
    Header,
    /// A method that the protocol does not define at this level.
    Method,
    /// A value that the negotiated level does not have, or a record of a level
    /// this code does not know.
    Level,
    /// A record that is not the one its [`Ref`] names.
    Digest,
}

/// What a message is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A call, or a one-way message when its transaction is 0.
    Request = 0,
    /// The answer to the request with the same transaction.
    Response = 1,
    /// A message from the server that answers nothing.
    Event = 2,
    /// A failed request: the body is one `u32`, an error of the method or a
    /// [`status`] code.
    Error = 3,
}

impl Kind {
    const ALL: [Self; 4] = [Self::Request, Self::Response, Self::Event, Self::Error];
}

/// The 16 bytes in front of every message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub kind: Kind,
    pub protocol: u32,
    pub method: u32,
    /// Pairs a response with its request; 0 for one-way requests and events.
    pub transaction: u32,
}

impl Header {
    #[must_use]
    pub fn encode(self) -> [u8; HEADER_SIZE] {
        let mut out = [0; HEADER_SIZE];
        out[..2].copy_from_slice(&VERSION.to_le_bytes());
        out[2..4].copy_from_slice(&(self.kind as u16).to_le_bytes());
        out[4..8].copy_from_slice(&self.protocol.to_le_bytes());
        out[8..12].copy_from_slice(&self.method.to_le_bytes());
        out[12..].copy_from_slice(&self.transaction.to_le_bytes());
        out
    }

    /// The header and the body after it.
    pub fn decode(bytes: &[u8]) -> Result<(Self, &[u8]), Error> {
        let (head, body) = bytes
            .split_first_chunk::<HEADER_SIZE>()
            .ok_or(Error::Short)?;
        let [
            v0,
            v1,
            k0,
            k1,
            p0,
            p1,
            p2,
            p3,
            m0,
            m1,
            m2,
            m3,
            t0,
            t1,
            t2,
            t3,
        ] = *head;
        let kind = Kind::ALL.get(usize::from(le::u16([k0, k1]))).copied();
        match kind {
            Some(kind) if le::u16([v0, v1]) == VERSION => Ok((
                Self {
                    kind,
                    protocol: le::u32([p0, p1, p2, p3]),
                    method: le::u32([m0, m1, m2, m3]),
                    transaction: le::u32([t0, t1, t2, t3]),
                },
                body,
            )),
            _ => Err(Error::Header),
        }
    }
}

/// Error codes common to every protocol, sent in the body of an
/// [`Kind::Error`] message. Protocol errors stay below [`CONTROL`].
pub mod status {
    /// The method does not exist at the negotiated level.
    pub const UNKNOWN_METHOD: u32 = super::CONTROL;
    /// The request did not decode.
    pub const BAD_MESSAGE: u32 = super::CONTROL + 1;
    /// No level is common to both ends.
    pub const UNSUPPORTED: u32 = super::CONTROL + 2;
    /// A `hello` came after the channel's level was fixed.
    pub const LATE_HELLO: u32 = super::CONTROL + 3;
    /// The `hello` named another protocol than the server's, or none on a
    /// channel of a third-party protocol, which serves nothing before it.
    pub const WRONG_PROTOCOL: u32 = super::CONTROL + 4;
}

/// Control methods that every protocol answers.
pub mod control {
    use super::{Decoder, Encoder, Error, MAX_PROTOCOL_NAME, Text, Wire, decode, status};

    /// The first message on a channel: `Hello` in, `Welcome` back.
    pub const HELLO: u32 = super::CONTROL;

    /// The levels a client speaks, both included, and on a channel of a
    /// third-party protocol its name. Its layout is fixed at the first public
    /// release and never changes after it: what comes later is another
    /// control method.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct Hello<'a> {
        pub min: u32,
        pub max: u32,
        pub name: Option<Text<'a, MAX_PROTOCOL_NAME>>,
    }

    /// The level both ends use from now on.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct Welcome {
        pub level: u32,
    }

    /// What a server speaks: the levels `floor` to `max` and, for a
    /// third-party protocol, its name. `speaks` of each generated protocol
    /// makes it.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Speaks<'n> {
        /// The protocol's first level, which a client that sends no `hello`
        /// speaks.
        pub first: u32,
        /// The lowest level still safe to serve.
        pub floor: u32,
        pub max: u32,
        pub name: Option<&'n str>,
    }

    impl<'n> Speaks<'n> {
        /// The levels `FLOOR` to `MAX` of a protocol whose first is `FIRST`,
        /// which must be in order for this to compile.
        #[must_use]
        pub const fn levels<const FIRST: u32, const FLOOR: u32, const MAX: u32>(
            name: Option<&'n str>,
        ) -> Self {
            const {
                assert!(
                    FIRST <= FLOOR && FLOOR <= MAX,
                    "the server knows no level that is still safe to serve"
                );
            }
            Self {
                first: FIRST,
                floor: FLOOR,
                max: MAX,
                name,
            }
        }
    }

    impl Hello<'_> {
        /// The highest level in both ranges, which a server answers with.
        #[must_use]
        pub fn agree(self, min: u32, max: u32) -> Option<Welcome> {
            let level = self.max.min(max);
            (level >= self.min.max(min)).then_some(Welcome { level })
        }
    }

    /// The level of one channel, which its first request fixes for good:
    /// `hello` negotiates it, and any other request speaks the protocol's
    /// first level. It is refused if the server's floor is above that, or on a
    /// third-party protocol, which needs a `hello` with its name first. What
    /// is refused fixes nothing.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct Session {
        level: Option<u32>,
    }

    /// What a server does with a request, as [`Session::accept`] decides.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Accepted {
        /// Answer the request with this level or error code: a `hello`, or
        /// a request that needed one first ([`Session::speak`]).
        Hello(Result<Welcome, u32>),
        /// Serve the request at this level.
        Serve(u32),
    }

    impl Session {
        /// Decides what to do with a request for `method` with `body`, from a
        /// server that speaks `speaks`.
        pub fn accept(&mut self, method: u32, body: &[u8], speaks: Speaks<'_>) -> Accepted {
            if method != HELLO {
                return match self.speak(speaks) {
                    Ok(level) => Accepted::Serve(level),
                    Err(code) => Accepted::Hello(Err(code)),
                };
            }
            if self.level.is_some() {
                return Accepted::Hello(Err(status::LATE_HELLO));
            }
            let agreed = decode::<Hello<'_>>(body, &[], 0)
                .map_err(|_| status::BAD_MESSAGE)
                .and_then(|hello| {
                    if hello.name.map(|name| name.0) != speaks.name {
                        return Err(status::WRONG_PROTOCOL);
                    }
                    hello
                        .agree(speaks.floor, speaks.max)
                        .ok_or(status::UNSUPPORTED)
                });
            self.level = agreed.ok().map(|welcome| welcome.level);
            Accepted::Hello(agreed)
        }

        /// The channel's level, once its first request fixed it.
        #[must_use]
        pub const fn level(&self) -> Option<u32> {
            self.level
        }

        /// The channel's level, fixing it at the protocol's first level if no
        /// request came yet.
        ///
        /// # Errors
        ///
        /// Before a `hello`, `WRONG_PROTOCOL` on a third-party protocol, and
        /// `UNSUPPORTED` if the first level is below the floor.
        pub fn speak(&mut self, speaks: Speaks<'_>) -> Result<u32, u32> {
            if let Some(level) = self.level {
                return Ok(level);
            }
            if speaks.name.is_some() {
                return Err(status::WRONG_PROTOCOL);
            }
            if speaks.first < speaks.floor {
                return Err(status::UNSUPPORTED);
            }
            Ok(*self.level.insert(speaks.first))
        }
    }

    impl<'a> Wire<'a> for Hello<'a> {
        fn encode(&self, encoder: &mut Encoder<'_>) -> Result<(), Error> {
            encoder.u32(self.min)?;
            encoder.u32(self.max)?;
            self.name.encode(encoder)
        }

        fn decode(decoder: &mut Decoder<'a>) -> Result<Self, Error> {
            Ok(Self {
                min: decoder.u32()?,
                max: decoder.u32()?,
                name: Option::decode(decoder)?,
            })
        }
    }

    impl Wire<'_> for Welcome {
        fn encode(&self, encoder: &mut Encoder<'_>) -> Result<(), Error> {
            encoder.u32(self.level)
        }

        fn decode(decoder: &mut Decoder<'_>) -> Result<Self, Error> {
            Ok(Self {
                level: decoder.u32()?,
            })
        }
    }
}

/// Writes a body into a buffer and the handles it carries into another.
#[derive(Debug)]
pub struct Encoder<'a> {
    bytes: &'a mut [u8],
    len: usize,
    handles: &'a mut [u64],
    count: usize,
    level: u32,
}

impl<'a> Encoder<'a> {
    /// An encoder for the negotiated `level`.
    pub fn new(bytes: &'a mut [u8], handles: &'a mut [u64], level: u32) -> Self {
        Self {
            bytes,
            len: 0,
            handles,
            count: 0,
            level,
        }
    }

    #[must_use]
    pub const fn level(&self) -> u32 {
        self.level
    }

    /// Checks that a field which restricts, and which this level lacks, may be
    /// left out: only while it says nothing.
    pub const fn leave_out<T>(&self, field: &Option<T>) -> Result<(), Error> {
        match field {
            Some(_) => Err(Error::Level),
            None => Ok(()),
        }
    }

    /// Bytes and handles written so far.
    #[must_use]
    pub const fn finish(self) -> (usize, usize) {
        (self.len, self.count)
    }

    fn put(&mut self, data: &[u8]) -> Result<(), Error> {
        let end = self.len.checked_add(data.len()).ok_or(Error::Full)?;
        self.bytes
            .get_mut(self.len..end)
            .ok_or(Error::Full)?
            .copy_from_slice(data);
        self.len = end;
        Ok(())
    }

    pub fn u8(&mut self, value: u8) -> Result<(), Error> {
        self.put(&[value])
    }

    pub fn u16(&mut self, value: u16) -> Result<(), Error> {
        self.put(&value.to_le_bytes())
    }

    pub fn u32(&mut self, value: u32) -> Result<(), Error> {
        self.put(&value.to_le_bytes())
    }

    pub fn u64(&mut self, value: u64) -> Result<(), Error> {
        self.put(&value.to_le_bytes())
    }

    pub fn bool(&mut self, value: bool) -> Result<(), Error> {
        self.u8(u8::from(value))
    }

    /// The length of a list of at most `max` items, before its items.
    pub fn count(&mut self, len: usize, max: usize) -> Result<(), Error> {
        if len > max {
            return Err(Error::Long);
        }
        self.u32(u32::try_from(len).map_err(|_| Error::Long)?)
    }

    /// At most `max` bytes, with their length in front.
    pub fn bytes(&mut self, data: &[u8], max: usize) -> Result<(), Error> {
        self.count(data.len(), max)?;
        self.put(data)
    }

    /// A handle, written as its index in the handles of the message. The
    /// index goes first, so a handle whose index does not fit is not taken.
    pub fn handle(&mut self, handle: u64) -> Result<(), Error> {
        let index = self.count;
        if index >= MAX_HANDLES || index >= self.handles.len() {
            return Err(Error::TooManyHandles);
        }
        self.u32(u32::try_from(index).map_err(|_| Error::TooManyHandles)?)?;
        let slot = self.handles.get_mut(index).ok_or(Error::TooManyHandles)?;
        *slot = handle;
        self.count = index.saturating_add(1);
        Ok(())
    }

    /// Fails with [`Error::Level`] when the negotiated level is below `since`.
    pub fn require(&self, since: u32) -> Result<(), Error> {
        if self.level < since {
            return Err(Error::Level);
        }
        Ok(())
    }
}

/// Reads a body, borrowing text and bytes from it.
#[derive(Debug)]
pub struct Decoder<'a> {
    bytes: &'a [u8],
    at: usize,
    handles: &'a [u64],
    used: usize,
    level: u32,
}

impl<'a> Decoder<'a> {
    /// A decoder for the negotiated `level`.
    pub fn new(bytes: &'a [u8], handles: &'a [u64], level: u32) -> Result<Self, Error> {
        if handles.len() > MAX_HANDLES {
            return Err(Error::TooManyHandles);
        }
        Ok(Self {
            bytes,
            at: 0,
            handles,
            used: 0,
            level,
        })
    }

    #[must_use]
    pub const fn level(&self) -> u32 {
        self.level
    }

    /// Succeeds only if every byte and every handle was used.
    pub fn finish(self) -> Result<(), Error> {
        if self.at != self.bytes.len() {
            return Err(Error::Trailing);
        }
        if self.used != self.handles.len() {
            return Err(Error::UnusedHandle);
        }
        Ok(())
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], Error> {
        let end = self.at.checked_add(len).ok_or(Error::Short)?;
        let out = self.bytes.get(self.at..end).ok_or(Error::Short)?;
        self.at = end;
        Ok(out)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let mut out = [0; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    pub fn u8(&mut self) -> Result<u8, Error> {
        self.array().map(|[byte]| byte)
    }

    pub fn u16(&mut self) -> Result<u16, Error> {
        self.array().map(le::u16)
    }

    pub fn u32(&mut self) -> Result<u32, Error> {
        self.array().map(le::u32)
    }

    pub fn u64(&mut self) -> Result<u64, Error> {
        self.array().map(le::u64)
    }

    pub fn bool(&mut self) -> Result<bool, Error> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Error::Bool),
        }
    }

    /// The length of a list of at most `max` items.
    pub fn count(&mut self, max: usize) -> Result<usize, Error> {
        let len = usize::try_from(self.u32()?).map_err(|_| Error::Long)?;
        if len > max {
            return Err(Error::Long);
        }
        Ok(len)
    }

    /// At most `max` bytes, borrowed from the message.
    pub fn bytes(&mut self, max: usize) -> Result<&'a [u8], Error> {
        let len = self.count(max)?;
        self.take(len)
    }

    /// The next handle. Indices must follow the order of the fields, so a
    /// message has one encoding and each handle is taken once.
    pub fn handle(&mut self) -> Result<u64, Error> {
        let index = usize::try_from(self.u32()?).map_err(|_| Error::Handle)?;
        if index != self.used {
            return Err(Error::Handle);
        }
        let handle = *self.handles.get(index).ok_or(Error::Handle)?;
        self.used = index.saturating_add(1);
        Ok(handle)
    }

    /// Fails with [`Error::Level`] when the negotiated level is below `since`.
    pub fn require(&self, since: u32) -> Result<(), Error> {
        if self.level < since {
            return Err(Error::Level);
        }
        Ok(())
    }
}

/// A value with a wire encoding.
pub trait Wire<'a>: Sized {
    fn encode(&self, encoder: &mut Encoder<'_>) -> Result<(), Error>;
    fn decode(decoder: &mut Decoder<'a>) -> Result<Self, Error>;
}

/// Gives a unit struct its encoding: no bytes.
#[macro_export]
macro_rules! empty {
    ($name:ident) => {
        impl $crate::Wire<'_> for $name {
            fn encode(
                &self,
                _encoder: &mut $crate::Encoder<'_>,
            ) -> ::core::result::Result<(), $crate::Error> {
                ::core::result::Result::Ok(())
            }

            fn decode(
                _decoder: &mut $crate::Decoder<'_>,
            ) -> ::core::result::Result<Self, $crate::Error> {
                ::core::result::Result::Ok(Self)
            }
        }
    };
}

/// Encodes `value` alone as a body; returns the bytes and handles written.
pub fn encode<'a, T: Wire<'a>>(
    value: &T,
    level: u32,
    bytes: &mut [u8],
    handles: &mut [u64],
) -> Result<(usize, usize), Error> {
    let mut encoder = Encoder::new(bytes, handles, level);
    value.encode(&mut encoder)?;
    Ok(encoder.finish())
}

/// Encodes a header and `value` after it; returns the bytes and handles written.
pub fn message<'a, T: Wire<'a>>(
    header: Header,
    value: &T,
    level: u32,
    bytes: &mut [u8],
    handles: &mut [u64],
) -> Result<(usize, usize), Error> {
    let (head, body) = bytes
        .split_first_chunk_mut::<HEADER_SIZE>()
        .ok_or(Error::Full)?;
    *head = header.encode();
    let (len, count) = encode(value, level, body, handles)?;
    Ok((HEADER_SIZE.saturating_add(len), count))
}

/// Writes the answer to `request`: `result`, or its error code.
pub fn answer<'a, T: Wire<'a>>(
    request: &Header,
    result: Result<&T, u32>,
    level: u32,
    bytes: &mut [u8],
    handles: &mut [u64],
) -> Result<(usize, usize), Error> {
    let reply = |kind| Header { kind, ..*request };
    match result {
        Ok(value) => message(reply(Kind::Response), value, level, bytes, handles),
        Err(code) => message(reply(Kind::Error), &code, level, bytes, handles),
    }
}

/// Decodes a whole body as one `T`.
pub fn decode<'a, T: Wire<'a>>(
    bytes: &'a [u8],
    handles: &'a [u64],
    level: u32,
) -> Result<T, Error> {
    let mut decoder = Decoder::new(bytes, handles, level)?;
    let value = T::decode(&mut decoder)?;
    decoder.finish()?;
    Ok(value)
}

/// For Kani proofs: any body of up to `$body` bytes with up to two
/// handles, at any level, either fails to decode as `$type` or encodes back
/// to exactly those bytes and handles. `$type` must hold no text: UTF-8
/// validation is too large for CBMC.
#[cfg(kani)]
#[macro_export]
macro_rules! decodes_back {
    ($type:ty, $body:expr) => {{
        let body: [u8; $body] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= $body);
        let handles: [u64; 2] = kani::any();
        let count: usize = kani::any();
        kani::assume(count <= 2);
        let (body, handles, level) = (&body[..len], &handles[..count], kani::any());
        if let Ok(value) = $crate::decode::<$type>(body, handles, level) {
            let mut bytes = [0; $body];
            let mut sent = [0; 2];
            let written = $crate::encode(&value, level, &mut bytes, &mut sent);
            assert!(written.is_ok_and(|(len, count)| {
                bytes.get(..len) == Some(body) && sent.get(..count) == Some(handles)
            }));
        }
    }};
}

/// The body of a reply to a call: `Ok(Ok(value))` for a response and
/// `Ok(Err(code))` for an error message, with the error of the method or a
/// [`status`] code.
pub fn reply<'a, T: Wire<'a>>(
    header: &Header,
    body: &'a [u8],
    handles: &'a [u64],
    level: u32,
) -> Result<Result<T, u32>, Error> {
    match header.kind {
        Kind::Response => decode(body, handles, level).map(Ok),
        Kind::Error => decode(body, handles, level).map(Err),
        Kind::Request | Kind::Event => Err(Error::Header),
    }
}

/// Numbers as the unsigned one of their width, with how each becomes it and
/// comes back.
macro_rules! numbers {
    ($($type:ty => $unsigned:ident($to:path, $from:path)),* $(,)?) => {$(
        impl Wire<'_> for $type {
            fn encode(&self, encoder: &mut Encoder<'_>) -> Result<(), Error> {
                encoder.$unsigned($to(*self))
            }

            fn decode(decoder: &mut Decoder<'_>) -> Result<Self, Error> {
                decoder.$unsigned().map($from)
            }
        }
    )*};
}

numbers! {
    u8 => u8(identity, identity),
    u16 => u16(identity, identity),
    u32 => u32(identity, identity),
    u64 => u64(identity, identity),
    i8 => u8(i8::cast_unsigned, u8::cast_signed),
    i16 => u16(i16::cast_unsigned, u16::cast_signed),
    i32 => u32(i32::cast_unsigned, u32::cast_signed),
    i64 => u64(i64::cast_unsigned, u64::cast_signed),
    f32 => u32(f32::to_bits, f32::from_bits),
    f64 => u64(f64::to_bits, f64::from_bits),
}

impl Wire<'_> for bool {
    fn encode(&self, encoder: &mut Encoder<'_>) -> Result<(), Error> {
        encoder.bool(*self)
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, Error> {
        decoder.bool()
    }
}

/// What a handle in a message refers to, as a type, so that a handle of one
/// kind cannot be passed where the IDL asks for another. The generated
/// module of each protocol adds its own, `Endpoint`, for a channel that
/// speaks that protocol.
pub mod kind {
    /// Any object.
    #[derive(Debug)]
    pub enum Any {}
    /// Shared memory.
    #[derive(Debug)]
    pub enum Memory {}
    /// A channel, whatever protocol it speaks.
    #[derive(Debug)]
    pub enum Channel {}
    /// A timeline: a counter that tells how far some work got.
    #[derive(Debug)]
    pub enum Timeline {}
}

/// A handle carried by a message, as the number it has in the process that
/// holds it, typed by what it refers to (`kind`). On the wire it is only an
/// index in the handles of the message, whatever its kind.
pub struct Handle<K = kind::Any> {
    raw: u64,
    kind: PhantomData<K>,
}

impl<K> Handle<K> {
    /// The handle numbered `raw` in this process, taken to be of kind `K`.
    #[must_use]
    pub const fn new(raw: u64) -> Self {
        Self {
            raw,
            kind: PhantomData,
        }
    }

    /// Its number in this process, for a system call.
    #[must_use]
    pub const fn raw(self) -> u64 {
        self.raw
    }
}

impl<K> Clone for Handle<K> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<K> Copy for Handle<K> {}

impl<K> PartialEq for Handle<K> {
    fn eq(&self, other: &Self) -> bool {
        self.raw == other.raw
    }
}

impl<K> Eq for Handle<K> {}

impl<K> Default for Handle<K> {
    fn default() -> Self {
        Self::new(0)
    }
}

impl<K> core::fmt::Debug for Handle<K> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter.debug_tuple("Handle").field(&self.raw).finish()
    }
}

impl<K> Wire<'_> for Handle<K> {
    fn encode(&self, encoder: &mut Encoder<'_>) -> Result<(), Error> {
        encoder.handle(self.raw)
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, Error> {
        decoder.handle().map(Self::new)
    }
}

/// UTF-8 text of at most `MAX` bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Text<'a, const MAX: usize>(pub &'a str);

impl<'a, const MAX: usize> Wire<'a> for Text<'a, MAX> {
    fn encode(&self, encoder: &mut Encoder<'_>) -> Result<(), Error> {
        encoder.bytes(self.0.as_bytes(), MAX)
    }

    fn decode(decoder: &mut Decoder<'a>) -> Result<Self, Error> {
        let bytes = decoder.bytes(MAX)?;
        core::str::from_utf8(bytes)
            .map(Self)
            .map_err(|_| Error::Utf8)
    }
}

/// At most `MAX` bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Bytes<'a, const MAX: usize>(pub &'a [u8]);

impl<'a, const MAX: usize> Wire<'a> for Bytes<'a, MAX> {
    fn encode(&self, encoder: &mut Encoder<'_>) -> Result<(), Error> {
        encoder.bytes(self.0, MAX)
    }

    fn decode(decoder: &mut Decoder<'a>) -> Result<Self, Error> {
        decoder.bytes(MAX).map(Self)
    }
}

/// A record type of a format, so that [`Ref`] can name it without a
/// lifetime: the generated code implements it for each struct of a format,
/// on the struct itself, with `'static` when it borrows.
pub trait Record {
    /// The record decoded from bytes that live for `'a`.
    type Value<'a>: Wire<'a>;
    /// How its digest starts: how digests are made, the format with its number
    /// and the struct, each ended by a 0, so that no digest is that of a record
    /// of another type or format.
    const DOMAIN: &'static [u8];
    /// From the first level with the format to the last this code knows. A
    /// record of a later one may hold what this code cannot tell apart from
    /// something else.
    const LEVELS: RangeInclusive<u32>;
}

/// Reads `body` as a record of type `T` at `level`, once whatever signed or
/// named it was checked; [`Ref::read`] does both for a record that another
/// names.
pub fn record<T: Record>(level: u32, body: &[u8]) -> Result<T::Value<'_>, Error> {
    if !T::LEVELS.contains(&level) {
        return Err(Error::Level);
    }
    if body.len() > MAX_BODY {
        return Err(Error::Long);
    }
    decode(body, &[], level)
}

/// A record of type `T`, named by the SHA-512 of its domain, the level it is
/// encoded at and its bytes.
pub struct Ref<T: Record> {
    digest: [u8; REF_SIZE],
    record: PhantomData<fn() -> T>,
}

impl<T: Record> Ref<T> {
    const fn new(digest: [u8; REF_SIZE]) -> Self {
        Self {
            digest,
            record: PhantomData,
        }
    }

    /// Names `body`, which must be a record of type `T` at `level`; `sha512`
    /// hashes the parts it is given one after another.
    pub fn of(
        level: u32,
        body: &[u8],
        sha512: impl FnOnce([&[u8]; 3]) -> [u8; REF_SIZE],
    ) -> Result<Self, Error> {
        record::<T>(level, body)?;
        Ok(Self::named(level, body, sha512))
    }

    fn named(level: u32, body: &[u8], sha512: impl FnOnce([&[u8]; 3]) -> [u8; REF_SIZE]) -> Self {
        Self::new(sha512([T::DOMAIN, &level.to_le_bytes(), body]))
    }

    /// Reads `body`, which came from anywhere, as the record this names, whose
    /// document is at `level`; `sha512` is as in [`Self::of`].
    pub fn read<'a>(
        &self,
        level: u32,
        body: &'a [u8],
        sha512: impl FnOnce([&[u8]; 3]) -> [u8; REF_SIZE],
    ) -> Result<T::Value<'a>, Error> {
        if body.len() > MAX_BODY {
            return Err(Error::Long);
        }
        if Self::named(level, body, sha512) != *self {
            return Err(Error::Digest);
        }
        record::<T>(level, body)
    }

    /// The digest, by which a record is looked for.
    #[must_use]
    pub const fn digest(&self) -> &[u8; REF_SIZE] {
        &self.digest
    }
}

impl<T: Record> Clone for Ref<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T: Record> Copy for Ref<T> {}

impl<T: Record> PartialEq for Ref<T> {
    fn eq(&self, other: &Self) -> bool {
        self.digest == other.digest
    }
}

impl<T: Record> Eq for Ref<T> {}

impl<T: Record> Default for Ref<T> {
    fn default() -> Self {
        Self::new([0; REF_SIZE])
    }
}

impl<T: Record> fmt::Debug for Ref<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Ref(")?;
        self.digest
            .iter()
            .try_for_each(|byte| write!(f, "{byte:02x}"))?;
        f.write_str(")")
    }
}

impl<T: Record> Wire<'_> for Ref<T> {
    fn encode(&self, encoder: &mut Encoder<'_>) -> Result<(), Error> {
        encoder.put(&self.digest)
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, Error> {
        decoder.array().map(Self::new)
    }
}

impl<'a, T: Wire<'a>> Wire<'a> for Option<T> {
    fn encode(&self, encoder: &mut Encoder<'_>) -> Result<(), Error> {
        encoder.bool(self.is_some())?;
        match self {
            Some(value) => value.encode(encoder),
            None => Ok(()),
        }
    }

    fn decode(decoder: &mut Decoder<'a>) -> Result<Self, Error> {
        if decoder.bool().map_err(|_| Error::Tag)? {
            T::decode(decoder).map(Some)
        } else {
            Ok(None)
        }
    }
}

/// Up to `MAX` items kept inline, so decoding never allocates.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct List<T: Copy + Default, const MAX: usize> {
    items: [T; MAX],
    len: usize,
}

impl<T: Copy + Default, const MAX: usize> Default for List<T, MAX> {
    fn default() -> Self {
        Self {
            items: [T::default(); MAX],
            len: 0,
        }
    }
}

impl<T: Copy + Default, const MAX: usize> List<T, MAX> {
    /// A list with a copy of `items`, or `None` if they are more than `MAX`.
    #[must_use]
    pub fn from_slice(items: &[T]) -> Option<Self> {
        let mut list = Self::default();
        list.items.get_mut(..items.len())?.copy_from_slice(items);
        list.len = items.len();
        Some(list)
    }

    /// Adds `item` at the end, or gives it back when the list is full.
    pub fn push(&mut self, item: T) -> Result<(), T> {
        match self.items.get_mut(self.len) {
            Some(slot) => {
                *slot = item;
                self.len = self.len.saturating_add(1);
                Ok(())
            }
            None => Err(item),
        }
    }

    #[must_use]
    pub fn as_slice(&self) -> &[T] {
        &self.items[..self.len]
    }
}

impl<'a, T: Wire<'a> + Copy + Default, const MAX: usize> Wire<'a> for List<T, MAX> {
    fn encode(&self, encoder: &mut Encoder<'_>) -> Result<(), Error> {
        encoder.count(self.len, MAX)?;
        self.as_slice()
            .iter()
            .try_for_each(|item| item.encode(encoder))
    }

    fn decode(decoder: &mut Decoder<'a>) -> Result<Self, Error> {
        let len = decoder.count(MAX)?;
        let mut list = Self::default();
        for slot in &mut list.items[..len] {
            *slot = T::decode(decoder)?;
        }
        list.len = len;
        Ok(list)
    }
}

#[cfg(feature = "arbitrary")]
pub mod arbitrary;

#[cfg(test)]
mod tests;

#[cfg(kani)]
mod proofs;
