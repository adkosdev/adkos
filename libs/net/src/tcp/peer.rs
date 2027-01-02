//! The other end of a connection, for tests and fuzzers.
//!
//! Attack: none, never part of a program

use alloc::vec::Vec;

use super::segment::{Reply, emit, parse};
use super::{ACK, FIN, PROTOCOL, RST, SYN};
use crate::peer::{GIVEN, OWN, ROUTER, SERVER};
use crate::{ETHERNET, FRAME, Stack, parse_ipv4};

/// A peer at the address of the router that says and hears everything in order.
#[derive(Debug, Clone, Copy)]
pub struct TcpPeer {
    port: u16,
    local: u16,
    next: u32,
    expected: u32,
}

impl TcpPeer {
    /// Opens a connection from `port` to `local`; `None` when it is refused.
    pub fn open(stack: &mut Stack, port: u16, local: u16) -> Option<Self> {
        let mut peer = Self {
            port,
            local,
            next: 100,
            expected: 0,
        };
        let answer = peer.send(stack, SYN, &[]);
        let packet = parse_ipv4(answer.get(ETHERNET..)?)?;
        let segment = parse(&packet).filter(|segment| segment.flags == SYN | ACK)?;
        peer.next = segment.ack;
        peer.expected = segment.seq.wrapping_add(1);
        peer.send(stack, ACK, &[]);
        Some(peer)
    }

    /// Takes the connection that `frame` of the stack asks the router for; `None`
    /// if it asks for none.
    pub fn take(stack: &mut Stack, frame: &[u8]) -> Option<Self> {
        let peer = Self::asked(frame)?;
        peer.send(stack, SYN | ACK, &[]);
        Some(Self {
            next: peer.next.wrapping_add(1),
            ..peer
        })
    }

    /// Takes no connection on the port that `frame` of the stack asks for.
    pub fn reject(stack: &mut Stack, frame: &[u8]) -> Option<()> {
        Self::asked(frame)?.send(stack, RST | ACK, &[]);
        Some(())
    }

    fn asked(frame: &[u8]) -> Option<Self> {
        let packet = parse_ipv4(frame.get(ETHERNET..)?)?;
        let segment = (packet.protocol == PROTOCOL).then(|| parse(&packet))??;
        (segment.flags == SYN).then(|| Self {
            port: segment.local,
            local: segment.port,
            next: 100,
            expected: segment.seq.wrapping_add(1),
        })
    }

    /// Sends `data`, and returns the frame that answers it.
    pub fn say(&mut self, stack: &mut Stack, data: &[u8]) -> Vec<u8> {
        let answer = self.send(stack, ACK, data);
        let len = u32::try_from(data.len()).unwrap_or_default();
        self.next = self.next.wrapping_add(len);
        answer
    }

    /// Says that it has the next `bytes` that came.
    pub fn hears(&mut self, stack: &mut Stack, bytes: u32) {
        self.expected = self.expected.wrapping_add(bytes);
        self.send(stack, ACK, &[]);
    }

    /// Says that it sends no more.
    pub fn ends(&mut self, stack: &mut Stack) {
        self.send(stack, ACK | FIN, &[]);
        self.next = self.next.wrapping_add(1);
    }

    pub fn breaks_off(&self, stack: &mut Stack) {
        self.send(stack, RST, &[]);
    }

    fn send(&self, stack: &mut Stack, flags: u8, data: &[u8]) -> Vec<u8> {
        let (mut frame, mut out) = ([0; FRAME], [0; FRAME]);
        let reply = Reply {
            mac: OWN,
            route: (SERVER, GIVEN),
            ports: (self.port, self.local),
            seq: self.next,
            ack: self.expected,
            flags,
            window: u16::MAX,
            data,
        };
        let len = emit(ROUTER, &reply, &mut frame);
        let (len, _) = stack.receive(frame.get(..len).unwrap_or_default(), &mut out);
        out.get(..len).unwrap_or_default().to_vec()
    }
}

/// The flags and the data of `frame`, if it is of TCP.
#[must_use]
pub fn tcp_of(frame: &[u8]) -> Option<(u8, &[u8])> {
    let packet = parse_ipv4(frame.get(ETHERNET..)?)?;
    let segment = (packet.protocol == PROTOCOL).then(|| parse(&packet))??;
    Some((segment.flags, segment.data))
}
