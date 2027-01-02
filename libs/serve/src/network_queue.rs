//! One queue of packets of a card, served by its driver: the memory a client
//! lent it, the packets it asks to send and those that wait to be taken. The
//! driver copies each packet, so the card never reaches the client's memory.
//!
//! Attack: `fuzz serve_network_queue`

use alloc::collections::VecDeque;

use adkos_protocols::network_queue::{
    Checksum, Failure, MAX_PACKETS, Piece, PostRequest, ReceiveRequest, ReceiveResponse, Received,
    SendRequest,
};

use crate::regions::{Region, Regions};

/// How many regions a queue keeps at once.
pub const REGIONS: usize = 4;
/// The most pieces of memory posted, and packets being sent, in one queue.
pub const MAX_DEPTH: u32 = 32;
/// The bytes of an Ethernet header, which every packet has.
pub const HEADER: usize = 14;
/// The bytes of the largest packet without that header, and with it.
pub const MOST: u32 = 1500;
pub const PACKET: usize = HEADER + MOST as usize;
/// What memory for packets is a multiple of, and starts at a multiple of.
pub const STEP: u16 = 64;
const _: () = assert!(PACKET.div_ceil(STEP as usize) <= MAX_PACKETS);

/// A queue that sends.
#[derive(Debug)]
pub struct Sender<R> {
    pub regions: Regions<R, REGIONS>,
}

impl<R: Region> Default for Sender<R> {
    fn default() -> Self {
        Self {
            regions: Regions::default(),
        }
    }
}

impl<R: Region> Sender<R> {
    /// Copies the packet of `send` to `packet` and returns its length.
    ///
    /// # Errors
    ///
    /// `Refused` for a packet too short or too long, memory that is not lent,
    /// or work that the card does not do.
    pub fn packet(&self, send: &SendRequest, packet: &mut [u8; PACKET]) -> Result<usize, Failure> {
        let asks =
            send.offload.is_some() || send.vlan.is_some() || send.stamp || send.launch.is_some();
        if asks {
            return Err(Failure::Refused);
        }
        let mut len = 0;
        for piece in send.pieces.as_slice() {
            len = self.copy(piece, len, packet).ok_or(Failure::Refused)?;
        }
        (len >= HEADER).then_some(len).ok_or(Failure::Refused)
    }

    /// Copies `piece` to `packet` from `at` on and returns where it ends.
    fn copy(&self, piece: &Piece, at: usize, packet: &mut [u8; PACKET]) -> Option<usize> {
        let end = at.checked_add(usize::try_from(piece.length).ok()?)?;
        let into = packet.get_mut(at..end)?;
        let (region, start) =
            self.regions
                .place(piece.region, piece.offset, piece.length.into())?;
        (region.read_bytes(start, into) == into.len()).then_some(end)
    }
}

/// Memory for one packet, or a part of it, that the client gave.
#[derive(Debug, Clone, Copy)]
struct Posted {
    number: u32,
    region: u32,
    offset: u64,
}

/// What a client waits for with `receive`, `wait` in milliseconds.
#[derive(Debug, Clone, Copy)]
struct Waiting {
    most: usize,
    wait: u64,
}

/// A queue that receives.
#[derive(Debug)]
pub struct Receiver<R> {
    pub regions: Regions<R, REGIONS>,
    /// The bytes of each piece of memory posted.
    size: u32,
    /// How many of them may be in the queue.
    depth: usize,
    posted: VecDeque<Posted>,
    filled: VecDeque<(Posted, Received)>,
    /// The clock, in milliseconds, when the first of `filled` came.
    since: u64,
    waiting: Option<Waiting>,
    dropped: u32,
}

impl<R: Region> Receiver<R> {
    /// A queue for `depth` pieces of `size` bytes, or `None` if they are not
    /// what [`MAX_DEPTH`] and [`STEP`] allow or cannot hold the largest packet.
    #[must_use]
    pub fn new(depth: u32, size: u32) -> Option<Self> {
        let pieces = PACKET.div_ceil(usize::try_from(size).ok().filter(|&size| size > 0)?);
        let fits = size.is_multiple_of(STEP.into()) && depth <= MAX_DEPTH;
        let depth = usize::try_from(depth).ok()?;
        (fits && pieces <= depth).then(|| Self {
            regions: Regions::default(),
            size,
            depth,
            posted: VecDeque::new(),
            filled: VecDeque::new(),
            since: 0,
            waiting: None,
            dropped: 0,
        })
    }

    /// Ends the loan of a region.
    ///
    /// # Errors
    ///
    /// `Refused` while memory of it is in the queue, or if it is not lent.
    pub fn take_back(&mut self, number: u32) -> Result<(), Failure> {
        if self.held().any(|posted| posted.region == number) {
            return Err(Failure::Refused);
        }
        self.regions.take_back(number).ok_or(Failure::Refused)
    }

    /// The memory in the queue, filled or not.
    fn held(&self) -> impl Iterator<Item = &Posted> {
        let filled = self.filled.iter().map(|(posted, _)| posted);
        filled.chain(&self.posted)
    }

    /// Takes the memory that `post` gives.
    ///
    /// # Errors
    ///
    /// `Full` past the depth, and `Refused` for none, for memory that is not
    /// lent, for a number that memory in the queue has or for headers apart.
    pub fn post(&mut self, post: &PostRequest) -> Result<(), Failure> {
        let end = post
            .posted
            .checked_add(u32::from(post.count))
            .ok_or(Failure::Refused)?;
        let bytes = u64::from(self.size).saturating_mul(post.count.into());
        let numbers = post.posted..end;
        let sound = !numbers.is_empty()
            && post.headers.is_none()
            && post.offset.is_multiple_of(STEP.into())
            && self
                .regions
                .place(post.region, post.offset, bytes)
                .is_some()
            && !self.held().any(|held| numbers.contains(&held.number));
        if !sound {
            return Err(Failure::Refused);
        }
        let held = self.held().count();
        if usize::from(post.count) > self.depth.saturating_sub(held) {
            return Err(Failure::Full);
        }
        let offsets = (post.offset..).step_by(self.size as usize);
        self.posted
            .extend(numbers.zip(offsets).map(|(number, offset)| Posted {
                number,
                region: post.region,
                offset,
            }));
        Ok(())
    }

    /// Whether the memory posted holds the largest packet.
    #[must_use]
    pub fn has_room(&self) -> bool {
        PACKET.div_ceil(self.size as usize) <= self.posted.len()
    }

    /// Puts `packet`, which came at `now`, in the memory posted first. Without
    /// room for all of it, it is dropped.
    pub fn deliver(&mut self, packet: &[u8], now: u64) {
        let size = self.size as usize;
        if packet.is_empty() {
            return;
        }
        if packet.len().div_ceil(size) > self.posted.len() {
            self.dropped = self.dropped.saturating_add(1);
            return;
        }
        if self.filled.is_empty() {
            self.since = now;
        }
        let mut parts = packet.chunks(size).peekable();
        while let Some(part) = parts.next() {
            let Some(posted) = self.posted.pop_front() else {
                return;
            };
            let place = self
                .regions
                .place(posted.region, posted.offset, part.len() as u64);
            let written = place.map_or(0, |(region, start)| region.write_bytes(start, part));
            let received = Received::default()
                .with_posted(posted.number)
                .with_length(u32::try_from(written).unwrap_or(0))
                .with_more(parts.peek().is_some())
                .with_checksum(Checksum::Unknown);
            self.filled.push_back((posted, received));
        }
    }

    /// Takes the wait of `receive`, which [`Self::answer`] ends.
    ///
    /// # Errors
    ///
    /// `Refused` with another waiting, or for a list that the largest packet
    /// does not fit in or that is too long.
    pub fn receive(&mut self, receive: ReceiveRequest) -> Result<(), Failure> {
        let most = usize::from(receive.most);
        let least = PACKET.div_ceil(self.size as usize);
        if self.waiting.is_some() || !(least..=MAX_PACKETS).contains(&most) {
            return Err(Failure::Refused);
        }
        self.waiting = Some(Waiting {
            most,
            wait: u64::from(receive.wait).div_ceil(1000),
        });
        Ok(())
    }

    /// When the client that waits is answered if no more packets come, by the
    /// clock in milliseconds: `None` if it waits for the first, or nobody does.
    #[must_use]
    pub fn due(&self) -> Option<u64> {
        let waiting = self.waiting?;
        if self.posted.is_empty() || self.filled.len() >= waiting.most {
            return Some(0);
        }
        (!self.filled.is_empty()).then(|| self.since.saturating_add(waiting.wait))
    }

    /// The answer to the client that waits, once it is due at `now`.
    pub fn answer(&mut self, now: u64) -> Option<ReceiveResponse> {
        let waiting = self.waiting?;
        if self.due()? > now {
            return None;
        }
        self.waiting = None;
        let whole = self
            .filled
            .iter()
            .take(waiting.most)
            .rposition(|(_, received)| !received.more)
            .map_or(0, |last| last.saturating_add(1));
        let mut response =
            ReceiveResponse::default().with_dropped(core::mem::take(&mut self.dropped));
        for (_, received) in self.filled.drain(..whole) {
            if response.packets.push(received).is_err() {
                break;
            }
        }
        self.since = now;
        Some(response)
    }

    /// Takes all memory out of the queue, and says whether a client waits for
    /// packets, which is answered `dropped`.
    pub fn cancel(&mut self) -> bool {
        self.posted.clear();
        self.filled.clear();
        self.waiting.take().is_some()
    }
}
