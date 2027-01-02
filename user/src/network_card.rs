//! What every driver of a network card does besides driving it: it serves
//! `network` on its channel and `network_queue` on each queue it opens. One
//! client, the network service, uses the card.
//!
//! Attack: `fuzz serve_network`, `fuzz serve_network_queue`

use adkos_protocols::network::{
    self, ChangedEvent, DescribeResponse, Event, Kind, LinkResponse, OpenRequest, UpResponse,
};
use alloc::vec::Vec;

use adkos_protocols::network_queue::{self as queue, Failure, ReceiveResponse, Request};
use adkos_serve::network::{Answer, Card};
use adkos_serve::network_queue::{MAX_DEPTH, PACKET, Receiver, Sender};
use adkos_wire::{Handle, Header, Kind as Message, MAX_MESSAGE, Wire, status};

use super::block::Lent;
use super::protocol::{self, Speaks};
use super::{Error, Interrupts, channel, clock, release, yield_now};

/// The packets that a card sends at once, each in a slot of its own.
pub const SLOTS: usize = MAX_DEPTH as usize;
/// How many packets are taken from the card before its client is heard again.
const PACKETS: usize = 32;
/// The most handles that a message of either protocol brings.
const MOST_HANDLES: usize = network::MESSAGE_HANDLES;
const _: () = assert!(queue::MESSAGE_HANDLES == MOST_HANDLES);
/// Milliseconds between two looks at the card, should an interrupt be lost.
const PAUSE: u64 = 10;

/// A card, as its driver drives it.
pub trait Hardware {
    /// The address its maker gave it.
    fn maker(&self) -> [u8; network::ADDRESS];
    /// Copies `packet` to `slot`, below [`SLOTS`] and free, and hands it to the
    /// card.
    fn send(&mut self, slot: u16, packet: &[u8]) -> Result<(), Error>;
    /// A slot whose packet the card is done with.
    fn sent(&mut self) -> Result<Option<u16>, Error>;
    /// The length of the next packet that came, copied to `packet`.
    fn receive(&mut self, packet: &mut [u8; PACKET]) -> Result<Option<usize>, Error>;
    /// The interrupts of the card, if it has any.
    fn interrupts(&self) -> Option<&Interrupts>;
}

/// A request still to be answered, and the level of its answer.
#[derive(Debug, Clone, Copy)]
struct Caller {
    header: Header,
    level: u32,
}

/// One end of a channel, which is closed with it.
#[derive(Debug)]
struct Peer {
    channel: u64,
    session: protocol::Session,
}

impl Drop for Peer {
    fn drop(&mut self) {
        release(self.channel);
    }
}

/// What came on a channel.
enum Heard<'b> {
    Nothing,
    Closed,
    /// Something that is answered already or needs no answer.
    Other,
    Call(Caller, &'b [u8], Option<u64>),
}

impl Peer {
    fn new(channel: u64) -> Self {
        protocol::limit(channel, MOST_HANDLES);
        Self {
            channel,
            session: protocol::Session::default(),
        }
    }

    /// The next request of the protocol that `speaks` tells.
    fn hear<'b>(
        &mut self,
        (protocol, speaks): (u32, Speaks<'static>),
        received: &'b mut [u8; MAX_MESSAGE],
    ) -> Heard<'b> {
        let (header, body, moved) = match protocol::receive_message(self.channel, received) {
            Ok(message) => message,
            Err(Error::WouldBlock) => return Heard::Nothing,
            Err(Error::PeerClosed | Error::BadHandle) => return Heard::Closed,
            Err(_) => return Heard::Other,
        };
        let ours = header.kind == Message::Request && header.protocol == protocol;
        let accept =
            || protocol::accept(self.channel, &mut self.session, &header, body, speaks).ok()?;
        if let Some(level) = ours.then(accept).flatten() {
            Heard::Call(Caller { header, level }, body, moved)
        } else {
            moved.into_iter().for_each(release);
            Heard::Other
        }
    }

    /// Answers `caller`, and says whether that is done: only a client that
    /// leaves no room for the answer can be told later.
    fn reply<'v, T: Wire<'v>>(&self, caller: Caller, value: Result<&T, u32>) -> bool {
        caller.header.transaction == 0
            || protocol::answer(self.channel, &caller.header, value, caller.level)
                != Err(Error::WouldBlock)
    }

    /// Answers `caller` that its request failed with `code`.
    fn fail(&self, caller: Caller, code: u32) {
        self.reply::<u32>(caller, Err(code));
    }

    /// Answers a request that did not decode.
    fn misread(&self, caller: Caller, error: adkos_wire::Error) {
        let code = if error == adkos_wire::Error::Method {
            status::UNKNOWN_METHOD
        } else {
            status::BAD_MESSAGE
        };
        self.fail(caller, code);
    }

    /// Answers a call of `network_queue` that gives nothing back.
    fn done(&self, caller: Caller, done: Result<(), Failure>) {
        match done {
            Ok(()) => {
                self.reply(caller, Ok(&queue::CancelResponse::default()));
            }
            Err(failure) => self.fail(caller, failure.value()),
        }
    }

    /// Answers `lend`, whose region `lend` keeps.
    fn lend(&self, caller: Caller, memory: u64, lend: impl FnOnce(Lent) -> Option<u32>) {
        match Lent::map(memory).and_then(lend) {
            Some(region) => {
                self.reply(
                    caller,
                    Ok(&queue::LendResponse::default().with_region(region)),
                );
            }
            None => self.done(caller, Err(Failure::Refused)),
        }
    }
}

/// Whose packet a slot of the card holds.
#[derive(Debug, Clone, Copy, Default)]
enum Slot {
    #[default]
    Free,
    For(Caller),
    /// The card sent it, which its sender still has to be told.
    Sent(Caller),
    /// Whoever sent it was answered or is gone.
    Nobody,
}

struct Sending {
    peer: Peer,
    queue: Sender<Lent>,
    depth: usize,
}

struct Receiving {
    peer: Peer,
    queue: Receiver<Lent>,
    waiting: Option<Caller>,
    /// What came, which the client still has to be told.
    told: Option<(Caller, ReceiveResponse)>,
}

impl Receiving {
    /// Answers the client that waits once its packets came, or later if it
    /// leaves no room for the answer.
    fn tell(&mut self) {
        if self.told.is_none()
            && let Some(response) = self.queue.answer(clock())
        {
            self.told = self.waiting.take().zip(Some(response));
        }
        let told =
            |(caller, response): &(Caller, ReceiveResponse)| self.peer.reply(*caller, Ok(response));
        if self.told.as_ref().is_some_and(told) {
            self.told = None;
        }
    }
}

struct Server<'h, H> {
    hardware: &'h mut H,
    card: Card,
    client: Peer,
    sending: Option<Sending>,
    receiving: Option<Receiving>,
    slots: [Slot; SLOTS],
    /// The client still has to be told of the last change of the link.
    changed: bool,
}

/// Serves the card to the client on `channel` until it hangs up.
///
/// # Errors
///
/// Those of a card that fails.
pub fn serve(hardware: &mut impl Hardware, channel: u64) -> Result<(), Error> {
    let card = Card::new(hardware.maker());
    let mut server = Server {
        hardware,
        card,
        client: Peer::new(channel),
        sending: None,
        receiving: None,
        slots: [Slot::Free; SLOTS],
        changed: true,
    };
    loop {
        server.tell_link();
        let heard = server.hear()?;
        let moved = server.move_packets()?;
        match heard {
            None => return Ok(()),
            Some(false) if !moved => server.rest(),
            Some(_) => {}
        }
    }
}

impl<H: Hardware> Server<'_, H> {
    /// Tells the client whether the link is up, once it changed: at the start
    /// too, so that the client of an earlier run of the driver opens all again.
    /// A client that is behind is told later.
    fn tell_link(&mut self) {
        if !self.changed {
            return;
        }
        let event = Event::Changed(ChangedEvent::default().with_link(self.card.link()));
        let sent = protocol::send_with(self.client.channel, |bytes, handles| {
            event.encode(network::SINCE, bytes, handles)
        });
        self.changed = sent == Err(Error::WouldBlock);
    }

    /// Serves one message of each channel, and says whether there was any, or
    /// `None` once the client is gone.
    fn hear(&mut self) -> Result<Option<bool>, Error> {
        let mut received = [0; MAX_MESSAGE];
        let speaks = (network::PROTOCOL, network::speaks::<{ network::SINCE }>());
        let mut any = true;
        match self.client.hear(speaks, &mut received) {
            Heard::Nothing => any = false,
            Heard::Closed => return Ok(None),
            Heard::Other => {}
            Heard::Call(caller, body, moved) => {
                moved.into_iter().for_each(release);
                self.answer(caller, body);
            }
        }
        any |= self.hear_sending(&mut received)?;
        any |= self.hear_receiving(&mut received);
        Ok(Some(any))
    }

    /// Answers a request of `network`.
    fn answer(&mut self, caller: Caller, body: &[u8]) {
        let request = match network::Request::decode(&caller.header, body, &[], caller.level) {
            Ok(request) => request,
            Err(error) => return self.client.misread(caller, error),
        };
        let client = &self.client;
        match self.card.answer(&request) {
            Answer::Described => {
                let description = self.card.describe();
                let response = DescribeResponse::default().with_description(description);
                client.reply(caller, Ok(&response));
                self.close_sending();
                self.receiving = None;
            }
            Answer::Link(link) => {
                client.reply(caller, Ok(&LinkResponse::default().with_link(link)));
            }
            Answer::Changed => {
                client.reply(caller, Ok(&UpResponse::default()));
                self.changed = true;
                if !self.card.up() {
                    self.drop_sends();
                }
            }
            Answer::Done => {
                client.reply(caller, Ok(&UpResponse::default()));
            }
            Answer::Open(open) => {
                if let Err(failure) = self.open(caller, open) {
                    self.client.fail(caller, failure.value());
                }
            }
            Answer::Failed(failure) => client.fail(caller, failure.value()),
            Answer::Unknown => client.fail(caller, status::UNKNOWN_METHOD),
        }
    }

    /// Closes the queue that sends. What the card still sends of it is
    /// answered to nobody.
    fn close_sending(&mut self) {
        self.sending = None;
        for slot in &mut self.slots {
            *slot = match *slot {
                Slot::For(_) => Slot::Nobody,
                Slot::Sent(_) => Slot::Free,
                other => other,
            };
        }
    }

    /// Opens a queue and hands its channel to the client.
    fn open(&mut self, caller: Caller, open: OpenRequest) -> Result<(), network::Failure> {
        let taken = match open.kind {
            Kind::Send => self.sending.is_some(),
            _ => self.receiving.is_some(),
        };
        if taken {
            return Err(network::Failure::Full);
        }
        let depth = usize::try_from(open.depth).map_err(|_| network::Failure::Refused)?;
        let receiver = match open.kind {
            Kind::Send => None,
            _ => Some(Receiver::new(open.depth, open.size).ok_or(network::Failure::Refused)?),
        };
        let (own, other) = channel().map_err(|_| network::Failure::Failed)?;
        let peer = Peer::new(own);
        let response = network::OpenResponse::default().with_queue(Handle::new(other));
        let (channel, header) = (self.client.channel, &caller.header);
        let sent = header.transaction != 0
            && protocol::answer(channel, header, Ok(&response), caller.level).is_ok();
        if !sent {
            release(other);
            return Ok(());
        }
        if let Some(queue) = receiver {
            self.receiving = Some(Receiving {
                peer,
                queue,
                waiting: None,
                told: None,
            });
        } else {
            self.sending = Some(Sending {
                peer,
                queue: Sender::default(),
                depth,
            });
        }
        Ok(())
    }

    /// Serves one message of the queue that sends, and says whether there was
    /// any.
    fn hear_sending(&mut self, received: &mut [u8; MAX_MESSAGE]) -> Result<bool, Error> {
        let Some(sending) = &mut self.sending else {
            return Ok(false);
        };
        let (caller, body, moved) = match sending.peer.hear(queue_speaks(), received) {
            Heard::Nothing => return Ok(false),
            Heard::Other => return Ok(true),
            Heard::Closed => {
                self.close_sending();
                return Ok(true);
            }
            Heard::Call(caller, body, moved) => (caller, body, moved),
        };
        let peer = &sending.peer;
        let Some(request) = decode(peer, caller, body, moved) else {
            return Ok(true);
        };
        let regions = &mut sending.queue.regions;
        match request {
            Request::Lend(lend) => {
                peer.lend(caller, lend.memory.raw(), |lent| regions.lend(lent));
            }
            Request::TakeBack(back) => {
                let taken = regions.take_back(back.region);
                peer.done(caller, taken.ok_or(Failure::Refused));
            }
            Request::Send(send) => {
                if let Err(failure) = self.send(caller, &send)? {
                    self.done_sending(caller, Err(failure));
                }
            }
            Request::Cancel(_) => {
                self.drop_sends();
                self.done_sending(caller, Ok(()));
            }
            Request::Post(_) | Request::Receive(_) => peer.done(caller, Err(Failure::Refused)),
            _ => peer.fail(caller, status::UNKNOWN_METHOD),
        }
        Ok(true)
    }

    fn done_sending(&self, caller: Caller, done: Result<(), Failure>) {
        if let Some(sending) = &self.sending {
            sending.peer.done(caller, done);
        }
    }

    /// Answers that the packets on their way out were dropped.
    fn drop_sends(&mut self) {
        for slot in &mut self.slots {
            if let (Slot::For(caller), Some(sending)) = (*slot, &self.sending) {
                sending.peer.done(caller, Err(Failure::Dropped));
                *slot = Slot::Nobody;
            }
        }
    }

    /// Hands the packet of `send` to the card, which answers `caller` once it
    /// is sent.
    fn send(
        &mut self,
        caller: Caller,
        send: &queue::SendRequest,
    ) -> Result<Result<(), Failure>, Error> {
        let Some(sending) = self.sending.as_ref().filter(|_| self.card.up()) else {
            return Ok(Err(Failure::Dropped));
        };
        let mut packet = [0; PACKET];
        let len = match sending.queue.packet(send, &mut packet) {
            Ok(len) => len,
            Err(failure) => return Ok(Err(failure)),
        };
        let busy = self.slots.iter().filter(|slot| !matches!(slot, Slot::Free));
        let room = busy.count() < sending.depth;
        let mut slots = (0..).zip(&mut self.slots);
        let free = slots.find(|(_, slot)| room && matches!(slot, Slot::Free));
        let Some((number, slot)) = free else {
            return Ok(Err(Failure::Full));
        };
        self.hardware
            .send(number, packet.get(..len).unwrap_or_default())?;
        *slot = Slot::For(caller);
        Ok(Ok(()))
    }

    /// Serves one message of the queue that receives, and says whether there
    /// was any.
    fn hear_receiving(&mut self, received: &mut [u8; MAX_MESSAGE]) -> bool {
        let Some(receiving) = &mut self.receiving else {
            return false;
        };
        let (caller, body, moved) = match receiving.peer.hear(queue_speaks(), received) {
            Heard::Nothing => return false,
            Heard::Other => return true,
            Heard::Closed => {
                self.receiving = None;
                return true;
            }
            Heard::Call(caller, body, moved) => (caller, body, moved),
        };
        let (peer, queue) = (&receiving.peer, &mut receiving.queue);
        let Some(request) = decode(peer, caller, body, moved) else {
            return true;
        };
        match request {
            Request::Lend(lend) => {
                peer.lend(caller, lend.memory.raw(), |lent| queue.regions.lend(lent));
            }
            Request::TakeBack(back) => peer.done(caller, queue.take_back(back.region)),
            Request::Post(post) => peer.done(caller, queue.post(&post)),
            Request::Receive(receive) => match queue.receive(receive) {
                Ok(()) => receiving.waiting = Some(caller),
                refused => peer.done(caller, refused),
            },
            Request::Cancel(_) => {
                queue.cancel();
                if let Some(waiting) = receiving.waiting.take() {
                    peer.done(waiting, Err(Failure::Dropped));
                }
                peer.done(caller, Ok(()));
            }
            Request::Send(_) => peer.done(caller, Err(Failure::Refused)),
            _ => peer.fail(caller, status::UNKNOWN_METHOD),
        }
        true
    }

    /// Takes what the card sent and received and answers who waited for it.
    /// What the client has no memory for waits in the card, where packets are
    /// only lost once its queue is full too. Says whether there was any packet.
    fn move_packets(&mut self) -> Result<bool, Error> {
        let mut any = false;
        while let Some(number) = self.hardware.sent()? {
            any = true;
            let slot = self.slots.get_mut(usize::from(number));
            let slot = slot.ok_or(Error::BadAddress)?;
            *slot = match *slot {
                Slot::For(caller) => Slot::Sent(caller),
                Slot::Nobody => Slot::Free,
                Slot::Free | Slot::Sent(_) => return Err(Error::BadAddress),
            };
        }
        self.tell_sent();
        let mut packet = [0; PACKET];
        for _ in 0..PACKETS {
            let receiving = self.receiving.as_ref();
            if receiving.is_some_and(|receiving| !receiving.queue.has_room()) {
                break;
            }
            let Some(len) = self.hardware.receive(&mut packet)? else {
                break;
            };
            any = true;
            let packet = packet.get(..len).unwrap_or_default();
            if let Some(receiving) = &mut self.receiving
                && self.card.wants(packet)
            {
                receiving.queue.deliver(packet, clock());
            }
        }
        if let Some(receiving) = &mut self.receiving {
            receiving.tell();
        }
        Ok(any)
    }

    /// Answers the packets that were sent. A client that leaves no room for
    /// the answer is told later, and its slot waits with it.
    fn tell_sent(&mut self) {
        let Some(sending) = &self.sending else {
            return;
        };
        let sent = queue::SendResponse::default();
        for slot in &mut self.slots {
            if let Slot::Sent(caller) = *slot
                && sending.peer.reply(caller, Ok(&sent))
            {
                *slot = Slot::Free;
            }
        }
    }

    /// Waits for the card or a message: all that the driver waits for.
    fn rest(&self) {
        let Some(interrupts) = self.hardware.interrupts() else {
            return yield_now();
        };
        let sending = self.sending.as_ref().map(|queue| queue.peer.channel);
        let receiving = self.receiving.as_ref();
        let due = receiving.and_then(|receiving| receiving.queue.due());
        let receiving = receiving.map(|queue| queue.peer.channel);
        let channels = [Some(self.client.channel), sending, receiving];
        let channels: Vec<u64> = channels.into_iter().flatten().collect();
        let until = clock().saturating_add(PAUSE);
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a wait that ends early or fails only makes the loop look again sooner"
        )]
        let _ = interrupts.wait(&channels, until.min(due.unwrap_or(u64::MAX)));
    }
}

fn queue_speaks() -> (u32, Speaks<'static>) {
    (queue::PROTOCOL, queue::speaks::<{ queue::SINCE }>())
}

/// Where in its memory the card put a packet and how long it is, when it says
/// that `slot` holds `len` bytes, the first `header` of them not of the packet.
/// `None` for a slot that is not one of [`SLOTS`] of `size` bytes each, which
/// only a broken card names.
#[must_use]
pub fn packet_in(slot: u16, len: usize, (size, header): (usize, usize)) -> Option<(usize, usize)> {
    let at = usize::from(slot).checked_mul(size)?.checked_add(header)?;
    let len = len.saturating_sub(header).min(PACKET);
    (usize::from(slot) < SLOTS).then_some((at, len.min(size.saturating_sub(header))))
}

/// The request of `caller`, or `None` once it is told that it did not decode.
fn decode(peer: &Peer, caller: Caller, body: &[u8], moved: Option<u64>) -> Option<Request> {
    Request::decode(&caller.header, body, moved.as_slice(), caller.level)
        .inspect_err(|error| {
            moved.into_iter().for_each(release);
            peer.misread(caller, *error);
        })
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_card_that_lies_about_a_packet_reaches_no_other_memory() {
        let last = MAX_DEPTH - 1;
        for (slot, len, expected) in [
            (0, 72, Some((12, 60))),
            (0, 12, Some((12, 0))),
            (0, 0, Some((12, 0))),
            (1, usize::MAX, Some((2060, PACKET))),
            (last, 1526, Some((last as usize * 2048 + 12, 1514))),
            (last + 1, 72, None),
            (u16::MAX.into(), 72, None),
        ] {
            let slot = u16::try_from(slot).unwrap();
            assert_eq!(packet_in(slot, len, (2048, 12)), expected, "{slot} {len}");
        }
        assert_eq!(packet_in(0, 9000, (64, 12)), Some((12, 52)));
    }
}
