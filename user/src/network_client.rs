//! A network card over the `network` and `network_queue` protocols, for the
//! network service: one queue each way, each with memory lent once. When the
//! driver starts again, all is opened again and only packets are lost.
//!
//! Attack: `user/src/network_client/slots.rs::a_driver_that_lies_about_a_packet_is_found_out`

use adkos_protocols::network::{
    self, ADDRESS, DescribeRequest, DescribeResponse, Description, Event, Kind, OpenRequest,
    OpenResponse, UpRequest, UpResponse,
};
use adkos_protocols::network_queue::{
    self as queue, LendRequest, LendResponse, Piece, PostRequest, ReceiveRequest, ReceiveResponse,
    SendRequest,
};
use adkos_serve::network_queue::MOST;
use adkos_wire::{Bytes, Handle, Header, List, MAX_MESSAGE, Wire};

use super::{CHANNEL_DEPTH, Error, Patience, Shared, clock, protocol, release, wait_any};

/// The packets that fit in each queue. The answers to those being sent fit in
/// its channel.
const SLOTS: usize = COUNT as usize;
const COUNT: u16 = 32;
const SENDING_SLOTS: usize = CHANNEL_DEPTH;
const _: () = assert!(SENDING_SLOTS <= SLOTS);
/// The bytes of the memory of each packet.
const SLOT: usize = BYTES as usize;
const BYTES: u32 = 2048;
/// Milliseconds a driver that started has for each call while all is opened.
const OPENING: u64 = 2000;
/// Milliseconds to open all: the first time, when the driver may still have to
/// start, and again, when `net` serves nobody meanwhile.
const STARTING: u64 = protocol::patience::NET;
const AGAIN: u64 = 10_000;
/// How many times all is opened: each start of the driver tells an event that
/// may come before an answer.
const ATTEMPTS: usize = 8;
/// The longest wait for the card in one go, the most that [`Patience`] counts.
const LOOK: u64 = 100;
/// Milliseconds that the packets of one turn of `net` wait for room in the card
/// before the rest are dropped.
const SENDING: u64 = 2000;

mod slots;

use slots::Slots;

/// The card, as its driver serves it.
#[derive(Debug)]
pub struct Client {
    channel: u64,
    address: [u8; ADDRESS],
    queues: Queues,
    /// The last transaction of a queue.
    calls: u32,
    state: State,
    /// How much longer the packets of this turn wait for the card, together.
    patience: Patience,
}

#[derive(Debug)]
struct Queues {
    send: Queue,
    /// The transaction of the packet in each slot that the card may still read.
    sending: [Option<u32>; SENDING_SLOTS],
    /// The card sent none of them in [`SENDING`].
    stalled: bool,
    receive: Queue,
    slots: Slots,
    /// A call waits for packets.
    waiting: bool,
}

/// One queue and the memory lent to it.
#[derive(Debug)]
struct Queue {
    channel: u64,
    memory: Shared,
    region: u32,
}

impl Drop for Queue {
    fn drop(&mut self) {
        release(self.channel);
    }
}

/// What became of the driver.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Serving,
    /// Its link went down, as when it starts again, so all is opened again.
    Down,
    /// It closed its channel, or said what cannot be.
    Gone(Error),
}

impl Client {
    /// Opens the card that the driver on `channel` serves, once it started.
    ///
    /// # Errors
    ///
    /// Those of the channel, `WrongObject` for a card this client cannot use,
    /// and `NoMemory` without memory to lend.
    pub fn open(channel: u64) -> Result<Self, Error> {
        let (address, queues) = protocol::within(STARTING, || open(channel))?;
        Ok(Self {
            channel,
            address,
            queues,
            calls: 0,
            state: State::Serving,
            patience: Patience::new(SENDING),
        })
    }

    /// The address of the card.
    #[must_use]
    pub const fn address(&self) -> [u8; ADDRESS] {
        self.address
    }

    /// The channels where a packet, or news of the driver, comes.
    #[must_use]
    pub const fn channels(&self) -> [u64; 2] {
        [self.channel, self.queues.receive.channel]
    }

    /// Whether it waits for packets with memory for many, so that one of its
    /// channels tells all there is to know; if not, it has to be looked at again
    /// soon.
    #[must_use]
    pub fn is_waiting(&self) -> bool {
        let queues = &self.queues;
        self.state == State::Serving && queues.waiting && !queues.slots.half_free()
    }

    /// Hears what the driver says of itself, and opens all again if it started
    /// again. Packets on their way are lost, as they are on the wire. Each turn
    /// of `net` starts here, and its packets wait two seconds in all.
    ///
    /// # Errors
    ///
    /// That of a driver that is gone or broken.
    pub fn tend(&mut self) -> Result<(), Error> {
        self.patience = Patience::new(SENDING);
        self.hear();
        match self.state {
            State::Serving => Ok(()),
            State::Down => {
                let (address, queues) = protocol::within(AGAIN, || open(self.channel))?;
                if address != self.address {
                    return Err(Error::WrongObject);
                }
                (self.queues, self.state) = (queues, State::Serving);
                Ok(())
            }
            State::Gone(error) => Err(error),
        }
    }

    fn hear(&mut self) {
        let mut message = [0; MAX_MESSAGE];
        for _ in 0..CHANNEL_DEPTH {
            match protocol::receive_message(self.channel, &mut message) {
                Err(Error::WouldBlock) => return,
                Err(error) => self.state = State::Gone(error),
                Ok((header, body, handle)) => {
                    handle.into_iter().for_each(release);
                    if went_down(&header, body) {
                        self.state = State::Down;
                    }
                }
            }
            if self.state != State::Serving {
                return;
            }
        }
    }

    /// Hands `packet` to the card. It waits for room, or for the driver to take
    /// the call before, while the card still sends, but not if it already
    /// waited in vain and none was sent since: then the packet is lost, as one
    /// can be on any network, and what it was part of is sent again like there.
    pub fn send(&mut self, packet: &[u8]) {
        loop {
            self.hear_sent();
            if self.state != State::Serving || packet.len() > SLOT {
                return;
            }
            if let Some(slot) = self.queues.sending.iter().position(Option::is_none)
                && self.send_from(slot, packet) != Err(Error::WouldBlock)
            {
                return;
            }
            if self.queues.stalled || self.patience.ran_out() {
                self.queues.stalled = true;
                return;
            }
            let until = clock().saturating_add(LOOK);
            match wait_any(&[self.queues.send.channel, self.channel], until) {
                Ok(_) | Err(Error::TimedOut) => {}
                Err(error) => self.state = State::Gone(error),
            }
            self.hear();
        }
    }

    fn send_from(&mut self, slot: usize, packet: &[u8]) -> Result<(), Error> {
        let queue = &self.queues.send;
        let at = slot.saturating_mul(SLOT);
        let call = next(&mut self.calls);
        let mut pieces = List::default();
        let piece = Piece::default()
            .with_region(queue.region)
            .with_offset(at as u64)
            .with_length(u32::try_from(packet.len()).unwrap_or(u32::MAX));
        pieces.push(piece).map_err(|_| Error::BadCall)?;
        if queue.memory.write_bytes(at, packet) != packet.len() {
            return Err(Error::BadCall);
        }
        let send = SendRequest::default().with_pieces(pieces);
        queue.tell(call, &queue::Request::Send(send))?;
        if let Some(slot) = self.queues.sending.get_mut(slot) {
            *slot = Some(call);
        }
        Ok(())
    }

    /// Frees the slots of the packets that were sent, or that the driver lost.
    fn hear_sent(&mut self) {
        let mut message = [0; MAX_MESSAGE];
        for _ in 0..CHANNEL_DEPTH {
            match protocol::receive_message(self.queues.send.channel, &mut message) {
                Err(Error::WouldBlock) => return,
                Err(error) => {
                    self.state = State::Gone(error);
                    return;
                }
                Ok((header, _, handle)) => {
                    handle.into_iter().for_each(release);
                    let mut slots = self.queues.sending.iter_mut();
                    if let Some(slot) = slots.find(|slot| **slot == Some(header.transaction)) {
                        *slot = None;
                        self.queues.stalled = false;
                    }
                }
            }
        }
    }

    /// The length of the next packet, copied to `packet`, if one came.
    pub fn receive(&mut self, packet: &mut [u8]) -> Option<usize> {
        if self.queues.slots.filled.is_empty() {
            self.take_packets(packet.len());
        }
        let read = self.read(packet);
        self.ask_for_packets();
        read
    }

    fn read(&mut self, packet: &mut [u8]) -> Option<usize> {
        let (slot, length) = self.queues.slots.filled.pop_front()?;
        let into = packet.get_mut(..length)?;
        let at = slot.saturating_mul(SLOT);
        (self.queues.receive.memory.read_bytes(at, into) == length).then_some(length)
    }

    /// Asks for the next packets while those that came are read, so that they
    /// come as fast as `net` answers them.
    fn ask_for_packets(&mut self) {
        if self.state == State::Serving
            && let Err(error) = self.queues.ask_for_packets(next(&mut self.calls))
            && error != Error::WouldBlock
        {
            self.state = State::Gone(error);
        }
    }

    /// Takes the packets, of at most `longest` bytes, that came.
    fn take_packets(&mut self, longest: usize) {
        let queues = &mut self.queues;
        if self.state != State::Serving || !queues.waiting {
            return;
        }
        let (mut reply, mut handle) = ([0; MAX_MESSAGE], 0);
        let answer = protocol::take_answer::<ReceiveResponse, _>(
            queues.receive.channel,
            (&mut reply, &mut handle),
            queue::SINCE,
            queue::Failure::from_value,
        );
        match answer {
            Err(protocol::Fault::Channel(Error::WouldBlock)) => {}
            Ok(response) if queues.slots.take_all(response.packets.as_slice(), longest) => {
                queues.waiting = false;
            }
            Err(protocol::Fault::Channel(error)) => self.state = State::Gone(error),
            _ => self.state = State::Gone(Error::WrongObject),
        }
    }
}

impl Queues {
    /// Gives the card the memory that is free once it is half of all, so that
    /// most packets take one call, and waits for packets with `call`. It goes
    /// on where it was if the driver first has to take what was sent.
    fn ask_for_packets(&mut self, call: u32) -> Result<(), Error> {
        while self.slots.half_free() {
            let slots = self.slots.free();
            let posted = u32::try_from(slots.start).map_err(|_| Error::BadCall)?;
            let count = u16::try_from(slots.len()).map_err(|_| Error::BadCall)?;
            let post = PostRequest::default()
                .with_posted(posted)
                .with_count(count)
                .with_region(self.receive.region)
                .with_offset(slots.start.saturating_mul(SLOT) as u64);
            self.receive.tell(0, &queue::Request::Post(post))?;
            self.slots.post(&slots);
        }
        if !self.waiting && self.slots.posted > 0 {
            let receive = ReceiveRequest::default().with_most(COUNT);
            self.receive.tell(call, &queue::Request::Receive(receive))?;
            self.waiting = true;
        }
        Ok(())
    }
}

impl Queue {
    /// Opens a queue of the card on `network` and lends it its memory.
    fn open(network: u64, kind: Kind) -> Result<Self, Error> {
        let size = if kind == Kind::Send { 0 } else { BYTES };
        let request = network::Request::Open(
            OpenRequest::default()
                .with_kind(kind)
                .with_depth(COUNT.into())
                .with_size(size),
        );
        let (mut reply, mut slot) = ([0; MAX_MESSAGE], 0);
        let opened: OpenResponse = ask(network, OPENING, &request, (&mut reply, &mut slot))?;
        let channel = opened.queue.raw();
        let (handle, memory) =
            Shared::create((SLOTS * SLOT) as u64).inspect_err(|_| release(channel))?;
        let mut queue = Self {
            channel,
            memory,
            region: 0,
        };
        let lend = queue::Request::Lend(LendRequest::default().with_memory(Handle::new(handle)));
        let answer: LendResponse = protocol::ask(
            channel,
            OPENING,
            |call, bytes, handles| lend.encode(call, queue::SINCE, bytes, handles),
            (&mut reply, &mut slot),
            queue::SINCE,
            queue::Failure::from_value,
        )
        .map_err(|fault| reason(&fault))?;
        queue.region = answer.region;
        Ok(queue)
    }

    /// Sends `request` as `call`, which is not answered if it is 0. With
    /// [`Error::WouldBlock`] the driver has to take the one before first.
    fn tell(&self, call: u32, request: &queue::Request) -> Result<(), Error> {
        protocol::send_with(self.channel, |bytes, handles| {
            request.encode(call, queue::SINCE, bytes, handles)
        })
        .map(drop)
    }
}

/// Opens the card on `channel`, from the start again each time the driver
/// starts again or an event comes before an answer. The link comes up last, as
/// that is such an event.
fn open(channel: u64) -> Result<([u8; ADDRESS], Queues), Error> {
    let mut last = Error::TimedOut;
    for _ in 0..ATTEMPTS {
        match try_open(channel) {
            Ok(opened) => return opened.ok_or(Error::WrongObject),
            Err(error @ (Error::WrongObject | Error::TimedOut)) => last = error,
            Err(error) => return Err(error),
        }
    }
    Err(last)
}

/// The address and the queues of the card on `channel`, or `None` if this
/// client cannot use it.
fn try_open(channel: u64) -> Result<Option<([u8; ADDRESS], Queues)>, Error> {
    let (mut reply, mut slot) = ([0; MAX_MESSAGE], 0);
    let describe = network::Request::Describe(DescribeRequest::default());
    let answer: DescribeResponse<'_> = ask(channel, STARTING, &describe, (&mut reply, &mut slot))?;
    let Some(address) = usable(&answer.description) else {
        return Ok(None);
    };
    let queues = Queues {
        send: Queue::open(channel, Kind::Send)?,
        sending: [None; SENDING_SLOTS],
        stalled: false,
        receive: Queue::open(channel, Kind::Receive)?,
        slots: Slots::default(),
        waiting: false,
    };
    let up = network::Request::Up(UpRequest::default().with_address(Bytes(&address)));
    let _: UpResponse = ask(channel, OPENING, &up, (&mut reply, &mut slot))?;
    Ok(Some((address, queues)))
}

/// Asks on `channel`, that of `network`.
fn ask<'b, T: Wire<'b>>(
    channel: u64,
    limit: u64,
    request: &network::Request<'_>,
    (reply, slot): (&'b mut [u8; MAX_MESSAGE], &'b mut u64),
) -> Result<T, Error> {
    protocol::ask(
        channel,
        limit,
        |call, bytes, handles| request.encode(call, network::SINCE, bytes, handles),
        (reply, slot),
        network::SINCE,
        network::Failure::from_value,
    )
    .map_err(|fault| reason(&fault))
}

/// The error of `fault`: one that the driver answered means that it started
/// again, or that it has no memory left.
const fn reason<F>(fault: &protocol::Fault<F>) -> Error {
    match fault {
        protocol::Fault::Channel(error) => *error,
        protocol::Fault::Failed(_) | protocol::Fault::Status(_) => Error::WrongObject,
    }
}

/// The address of the card that says `card` of itself, or `None` if its
/// packets do not go in slots as this client has them.
fn usable(card: &Description<'_>) -> Option<[u8; ADDRESS]> {
    let fits = |step: u16| SLOT.checked_rem(step.into()) == Some(0);
    let used = card.most >= MOST
        && card.depth as usize >= SLOTS
        && card.senders > 0
        && card.receivers > 0
        && fits(card.step)
        && fits(card.align);
    card.maker.0.try_into().ok().filter(|_| used)
}

/// Whether a message of the driver says that its link is down.
fn went_down(header: &Header, body: &[u8]) -> bool {
    matches!(
        Event::decode(header, body, &[], network::SINCE),
        Ok(Event::Changed(changed)) if !changed.link.up
    )
}

/// The next transaction after `call`, never 0.
fn next(call: &mut u32) -> u32 {
    *call = call.checked_add(1).unwrap_or(1);
    *call
}

#[cfg(test)]
mod tests;
