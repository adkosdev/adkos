//! TCP connections: each one is owned by a program, which opens, reads, writes and
//! closes it through the stack, while `tick` retransmits unacknowledged data.
//!
//! Attack: `fuzz net_frames`, `mutants libs/net/src/tcp.rs`

use alloc::vec::Vec;

use super::{ANY, Address, Event, FRAME, Mac, ORPHANS, Owner, Stack, held, open};
use segment::{Reply, emit};

pub const PROTOCOL: u8 = 6;
pub const RETRANSMIT: u64 = 1000;
pub const BUFFER: usize = 16 * 1024;
/// How long a closed connection may take to send what was written and to hear
/// that the peer ended too.
const CLOSING: u64 = 60 * RETRANSMIT;
const EPHEMERAL: u16 = 49152;
const EPHEMERAL_PORTS: u32 = 16384;
/// The most bytes that one segment carries, so that one call of
/// [`Stack::write`] takes.
pub const MSS: usize = 1460;
const RETRIES: u8 = 8;
const FIN: u8 = 1;
const SYN: u8 = 2;
const RST: u8 = 4;
const PSH: u8 = 8;
const ACK: u8 = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Free,
    SynSent,
    SynReceived,
    Established,
    CloseWait,
    LastAck,
    FinWait,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Closed;

/// How a connection broke off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Broken {
    /// It never opened: the peer does not take it.
    Rejected,
    /// It never opened: the peer did not answer.
    Unanswered,
    /// The peer broke it off.
    Reset,
    /// The peer stopped answering.
    TimedOut,
}

/// What its program may do with a connection now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Status {
    /// The bytes that wait to be read.
    pub unread: usize,
    /// How many more the service takes to send.
    pub room: usize,
    /// Whether the peer ended, so that no more than those come.
    pub has_ended: bool,
    /// Whether it is still to open.
    pub is_opening: bool,
    /// Whether its program ended its writing.
    pub has_finished: bool,
    pub broken: Option<Broken>,
}

impl Status {
    /// Whether nothing more comes from the peer.
    #[must_use]
    pub const fn is_over(&self) -> bool {
        self.has_ended || self.broken.is_some()
    }
}

/// Which sides said that they send no more.
#[derive(Debug, Clone, Copy)]
struct Ended {
    own: bool,
    peer: bool,
}

#[derive(Debug)]
pub struct Connection {
    state: State,
    id: u16,
    accepted: bool,
    owner: Option<Owner>,
    /// Its program ended, and it is still closing.
    orphan: bool,
    ended: Ended,
    closed_at: Option<u64>,
    mac: Mac,
    address: Address,
    port: u16,
    local: u16,
    unacked: u32,
    next: u32,
    expected: u32,
    pending: Vec<u8>,
    incoming: Vec<u8>,
    advertised: usize,
    sent_at: u64,
    retries: u8,
    received: usize,
    broken: Option<Broken>,
}

impl Connection {
    pub const FREE: Self = Self {
        state: State::Free,
        id: 0,
        accepted: false,
        owner: None,
        orphan: false,
        ended: Ended {
            own: false,
            peer: false,
        },
        closed_at: None,
        mac: [0; 6],
        address: [0; 4],
        port: 0,
        local: 0,
        unacked: 0,
        next: 0,
        expected: 0,
        pending: Vec::new(),
        incoming: Vec::new(),
        advertised: 0,
        sent_at: 0,
        retries: 0,
        received: 0,
        broken: None,
    };

    /// Whether it is open and waits on `port` to be accepted.
    fn waits(&self, port: u16) -> bool {
        self.local == port
            && !self.accepted
            && matches!(self.state, State::Established | State::CloseWait)
    }

    fn free(&mut self) -> Event {
        self.state = State::Free;
        Event::Closed(self.address, self.port, self.received)
    }

    /// Ends it as `broken` says.
    fn break_off(&mut self, broken: Broken) -> Event {
        self.broken = Some(broken);
        self.free()
    }

    /// Records the window a segment sent now advertises, and returns it.
    fn advertise(&mut self) -> u16 {
        self.advertised = BUFFER.saturating_sub(self.incoming.len());
        u16::try_from(self.advertised).unwrap_or(0)
    }
}

struct Local {
    mac: Mac,
    address: Address,
}

impl Local {
    fn reply<'a>(
        &self,
        connection: &Connection,
        seq: u32,
        flags: u8,
        window: u16,
        data: &'a [u8],
    ) -> Reply<'a> {
        Reply {
            mac: connection.mac,
            route: (self.address, connection.address),
            ports: (connection.local, connection.port),
            seq,
            ack: connection.expected,
            flags,
            window,
            data,
        }
    }

    fn send(
        &self,
        connection: &mut Connection,
        seq: u32,
        flags: u8,
        data: &[u8],
        out: &mut [u8; FRAME],
    ) -> usize {
        let window = connection.advertise();
        emit(
            self.mac,
            &self.reply(connection, seq, flags, window, data),
            out,
        )
    }
}

fn count(bytes: usize) -> u32 {
    u32::try_from(bytes).unwrap_or(0)
}

impl Stack {
    fn local(&self) -> Local {
        Local {
            mac: self.mac,
            address: self.lease().map_or([0; 4], |lease| lease.address),
        }
    }

    fn connection(&mut self, owner: Owner, handle: u16) -> Option<&mut Connection> {
        self.connections.iter_mut().find(|connection| {
            connection.id == handle && connection.accepted && connection.owner == Some(owner)
        })
    }

    fn sweep(&mut self) {
        self.connections
            .retain(|connection| connection.state != State::Free || connection.accepted);
    }

    fn admit(&mut self, connection: Connection) -> Option<&mut Connection> {
        self.sweep();
        let id = (0..=u16::MAX).find_map(|_| {
            self.issued = self.issued.wrapping_add(1).max(1);
            let id = self.issued;
            (!self.connections.iter().any(|c| c.id == id)).then_some(id)
        })?;
        self.connections.push(Connection { id, ..connection });
        self.connections.last_mut()
    }

    pub fn listen(&mut self, owner: Owner, port: u16) -> bool {
        let room = self.room(owner);
        super::claim(&mut self.listening, owner, port, room)
    }

    /// How many connections count against the limit of `owner`.
    #[must_use]
    pub fn connections_of(&self, owner: Owner) -> usize {
        self.connections
            .iter()
            .filter(|c| c.owner == Some(owner) && (c.accepted || c.state != State::Free))
            .count()
    }

    fn full(&self, owner: Owner) -> bool {
        self.used(owner).connections >= self.limit(owner).connections
    }

    pub fn accept(&mut self, owner: Owner, port: u16) -> Option<(u16, Address, u16)> {
        if !held(&self.listening, owner, port) || self.full(owner) {
            return None;
        }
        let connection = self.connections.iter_mut().find(|c| c.waits(port))?;
        connection.accepted = true;
        connection.owner = Some(owner);
        Some((connection.id, connection.address, connection.port))
    }

    pub fn connect(
        &mut self,
        owner: Owner,
        (address, port): (Address, u16),
        out: &mut [u8; FRAME],
    ) -> (Option<u16>, usize) {
        if port == 0 || address == ANY || self.full(owner) {
            return (None, 0);
        }
        let mac = match self.route(address) {
            Ok(mac) => mac,
            Err(ANY) => return (None, 0),
            Err(hop) => return (None, self.resolve(hop, out)),
        };
        let start = self.seed;
        let local = (0..EPHEMERAL_PORTS)
            .map(|step| start.rotate_left(16).wrapping_add(step) % EPHEMERAL_PORTS)
            .filter_map(|offset| EPHEMERAL.checked_add(u16::try_from(offset).ok()?))
            .take(64)
            .find(|&local| {
                !open(&self.listening, local)
                    && !self
                        .connections
                        .iter()
                        .any(|c| c.local == local && (c.state != State::Free || c.accepted))
            });
        let Some(local) = local else {
            return (None, 0);
        };
        let (now, own) = (self.now, self.local());
        let Some(connection) = self.admit(Connection {
            state: State::SynSent,
            accepted: true,
            owner: Some(owner),
            mac,
            address,
            port,
            local,
            unacked: start,
            next: start.wrapping_add(1),
            sent_at: now,
            pending: Vec::with_capacity(BUFFER),
            incoming: Vec::with_capacity(BUFFER),
            ..Connection::FREE
        }) else {
            return (None, 0);
        };
        let sent = own.send(connection, start, SYN, &[], out);
        (Some(connection.id), sent)
    }

    pub fn read(
        &mut self,
        owner: Owner,
        handle: u16,
        buffer: &mut [u8],
        out: &mut [u8; FRAME],
    ) -> (Result<usize, Closed>, usize) {
        let local = self.local();
        let Some(connection) = self.connection(owner, handle) else {
            return (Err(Closed), 0);
        };
        let taken = connection.incoming.len().min(buffer.len());
        if taken == 0 {
            let ended = matches!(
                connection.state,
                State::Free | State::CloseWait | State::LastAck
            );
            return (if ended { Err(Closed) } else { Ok(0) }, 0);
        }
        for (to, from) in buffer.iter_mut().zip(connection.incoming.drain(..taken)) {
            *to = from;
        }
        let opened =
            connection.advertised < MSS && BUFFER.saturating_sub(connection.incoming.len()) >= MSS;
        let sent = if opened && connection.state != State::Free {
            local.send(connection, connection.next, ACK, &[], out)
        } else {
            0
        };
        (Ok(taken), sent)
    }

    pub fn writable(&mut self, owner: Owner, handle: u16) -> Result<usize, Closed> {
        let connection = self.connection(owner, handle).ok_or(Closed)?;
        match connection.state {
            State::SynSent => Ok(0),
            State::Established | State::CloseWait => {
                Ok(BUFFER.saturating_sub(connection.pending.len()))
            }
            _ => Err(Closed),
        }
    }

    pub fn write(
        &mut self,
        owner: Owner,
        handle: u16,
        data: &[u8],
        out: &mut [u8; FRAME],
    ) -> (Result<usize, Closed>, usize) {
        let (local, now) = (self.local(), self.now);
        let Some(connection) = self.connection(owner, handle) else {
            return (Err(Closed), 0);
        };
        if connection.state == State::SynSent {
            return (Ok(0), 0);
        }
        if !matches!(connection.state, State::Established | State::CloseWait) {
            return (Err(Closed), 0);
        }
        let room = BUFFER.saturating_sub(connection.pending.len()).min(MSS);
        let data = data.get(..room).unwrap_or(data);
        if data.is_empty() {
            return (Ok(0), 0);
        }
        connection.pending.extend_from_slice(data);
        if connection.next == connection.unacked {
            connection.sent_at = now;
        }
        let seq = connection.next;
        connection.next = seq.wrapping_add(count(data.len()));
        let sent = local.send(connection, seq, ACK | PSH, data, out);
        (Ok(data.len()), sent)
    }

    /// What can be done with a connection, if `owner` has it.
    #[must_use]
    pub fn status(&self, owner: Owner, handle: u16) -> Option<Status> {
        let connection = self.held(owner, handle)?;
        let takes = matches!(connection.state, State::Established | State::CloseWait);
        let room = BUFFER.saturating_sub(connection.pending.len());
        Some(Status {
            unread: connection.incoming.len(),
            room: if takes { room } else { 0 },
            has_ended: connection.ended.peer,
            is_opening: connection.state == State::SynSent,
            has_finished: connection.ended.own,
            broken: connection.broken,
        })
    }

    /// The port of this machine and the place of the peer that a connection
    /// joins, if `owner` has it.
    #[must_use]
    pub fn ends(&self, owner: Owner, handle: u16) -> Option<(u16, (Address, u16))> {
        let connection = self.held(owner, handle)?;
        Some((connection.local, (connection.address, connection.port)))
    }

    fn held(&self, owner: Owner, handle: u16) -> Option<&Connection> {
        self.connections.iter().find(|connection| {
            connection.id == handle && connection.accepted && connection.owner == Some(owner)
        })
    }

    /// The bytes that wait to be read, which stay.
    #[must_use]
    pub fn unread(&self, owner: Owner, handle: u16) -> &[u8] {
        let connection = self.held(owner, handle);
        connection.map_or(&[], |connection| &connection.incoming)
    }

    /// Whether a connection waits on `port` for `owner` to accept it.
    #[must_use]
    pub fn is_waited_for(&self, owner: Owner, port: u16) -> bool {
        held(&self.listening, owner, port)
            && self
                .connections
                .iter()
                .any(|connection| connection.waits(port))
    }

    /// Takes no more connections on `port`, if it is of `owner`. Those that wait
    /// there are broken off by [`Self::reset_unheard`].
    pub fn unlisten(&mut self, owner: Owner, port: u16) {
        self.listening.retain(|slot| *slot != (port, owner));
    }

    /// Takes back what `owner`, which ended, still holds: one connection a
    /// call, whose last segment goes to `out`, until there is none left. The
    /// connections waiting on its ports go too, as no program can accept them.
    pub fn abandon(&mut self, owner: Owner, out: &mut [u8; FRAME]) -> Option<usize> {
        self.listening.retain(|slot| slot.1 != owner);
        self.bound.retain(|_, holder| holder != owner);
        let held = self
            .connections
            .iter()
            .find(|connection| connection.accepted && connection.owner == Some(owner));
        match held.map(|connection| connection.id) {
            Some(handle) => Some(self.close(owner, handle, out).0),
            None => self.reset_unheard(out),
        }
    }

    /// Resets one connection that waits to be accepted on a port where no
    /// program listens any more, until there is none left.
    pub fn reset_unheard(&mut self, out: &mut [u8; FRAME]) -> Option<usize> {
        let local = self.local();
        let connection = self.connections.iter_mut().find(|connection| {
            connection.state != State::Free
                && connection.owner.is_none()
                && !open(&self.listening, connection.local)
        })?;
        connection.free();
        Some(local.send(connection, connection.next, RST, &[], out))
    }

    /// Leaves the connections of `owner`, which ended, closing with no
    /// program behind them. Past [`ORPHANS`] of those, the ones whose program
    /// ended first are dropped, and their peer is reset when it next sends.
    pub(crate) fn orphan(&mut self, owner: Owner) {
        let ended = |connection: &Connection| connection.owner == Some(owner);
        self.connections.sort_by_key(ended);
        for connection in self.connections.iter_mut().filter(|c| ended(c)) {
            connection.orphan = true;
        }
        let orphans = self.connections.iter_mut().rev();
        for connection in orphans
            .filter(|c| c.orphan && c.state != State::Free)
            .skip(ORPHANS)
        {
            connection.free();
        }
    }

    /// Ends a connection, once what was written is sent. If something was left
    /// to read, the peer is told that it broke off.
    pub fn close(
        &mut self,
        owner: Owner,
        handle: u16,
        out: &mut [u8; FRAME],
    ) -> (usize, Option<Event>) {
        let (local, now) = (self.local(), self.now);
        let Some(connection) = self.connection(owner, handle) else {
            return (0, None);
        };
        connection.accepted = false;
        connection.closed_at = Some(now);
        if connection.state == State::Free {
            return (0, None);
        }
        if connection.state == State::SynSent || !connection.incoming.is_empty() {
            let sent = local.send(connection, connection.next, RST, &[], out);
            return (sent, Some(connection.free()));
        }
        (finish(connection, &local, now, out), None)
    }

    /// Ends what is written to a connection, which can still be read.
    pub fn finish(&mut self, owner: Owner, handle: u16, out: &mut [u8; FRAME]) -> usize {
        let (local, now) = (self.local(), self.now);
        let connection = self.connection(owner, handle);
        connection.map_or(0, |connection| finish(connection, &local, now, out))
    }

    pub fn tick(&mut self, now: u64, out: &mut [u8; FRAME]) -> (usize, Option<Event>) {
        self.now = now;
        self.sweep();
        let local = self.local();
        for connection in &mut self.connections {
            let waiting = now.wrapping_sub(connection.sent_at);
            if connection.state == State::Free {
                continue;
            }
            let closed = connection.closed_at;
            let is_late = closed.is_some_and(|at| now.wrapping_sub(at) >= CLOSING);
            let is_due = connection.next != connection.unacked && waiting >= RETRANSMIT;
            if is_late || (is_due && connection.retries >= RETRIES) {
                let sent = local.send(connection, connection.next, RST, &[], out);
                let broken = if connection.state == State::SynSent {
                    Broken::Unanswered
                } else {
                    Broken::TimedOut
                };
                return (sent, Some(connection.break_off(broken)));
            }
            if !is_due {
                continue;
            }
            connection.retries = connection.retries.saturating_add(1);
            connection.sent_at = now;
            let window = connection.advertise();
            let data = connection.pending.get(..MSS).unwrap_or(&connection.pending);
            let mut flags = ACK;
            if connection.state == State::SynSent {
                flags = SYN;
            } else if connection.state == State::SynReceived {
                flags |= SYN;
            } else if connection.ended.own && data.len() == connection.pending.len() {
                flags |= FIN;
            }
            let reply = local.reply(connection, connection.unacked, flags, window, data);
            return (emit(local.mac, &reply, out), None);
        }
        (0, None)
    }
}

/// Sends the FIN after what was written, unless it was sent or there is nobody
/// to hear it, and returns the length of the frame.
fn finish(connection: &mut Connection, local: &Local, now: u64, out: &mut [u8; FRAME]) -> usize {
    connection.state = match connection.state {
        State::Established => State::FinWait,
        State::CloseWait => State::LastAck,
        _ => return 0,
    };
    connection.ended.own = true;
    if connection.next == connection.unacked {
        connection.sent_at = now;
    }
    let seq = connection.next;
    connection.next = seq.wrapping_add(1);
    local.send(connection, seq, ACK | FIN, &[], out)
}

#[cfg(any(test, feature = "peer"))]
pub(crate) mod peer;
mod receive;
mod segment;
#[cfg(test)]
mod status_tests;
#[cfg(test)]
mod tests;

#[cfg(kani)]
pub(super) fn parse_is_bounded(packet: &super::Ipv4<'_>, len: usize) {
    if let Some(segment) = segment::parse(packet) {
        assert!(segment.data.len() + segment::HEADER <= len);
    }
}
