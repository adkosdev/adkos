//! The UDP ports that are bound and the messages that wait on them.
//!
//! Attack: `fuzz net_frames`, `fuzz serve_internet`

use alloc::collections::{BTreeMap, VecDeque};
use alloc::vec::Vec;

use super::{Address, Owner};

/// The bytes of messages that wait on one port; past it, the new ones are
/// dropped and counted.
pub const MAX_WAITING: usize = 256 << 10;

/// The bytes that wait on all of them together, past which a port only keeps
/// [`MIN_WAITING`]: what others on the network send never takes the memory of
/// the service.
pub const MAX_WAITING_IN_ALL: usize = 1 << 20;

/// What a port may keep whatever waits on the others.
pub const MIN_WAITING: usize = 16 << 10;

/// The least places that the queue of a port is made smaller to.
const FEW: usize = 16;

/// What a message counts for besides its data, about what its place in the
/// queue and its allocation take.
const RECORD: usize = 64;

#[derive(Debug)]
struct Message {
    from: (Address, u16),
    data: Vec<u8>,
}

const fn cost(data: &[u8]) -> usize {
    data.len().saturating_add(RECORD)
}

#[derive(Debug)]
struct Port {
    owner: Owner,
    waiting: VecDeque<Message>,
    bytes: usize,
    dropped: u32,
}

#[derive(Debug)]
pub struct Ports {
    bound: BTreeMap<u16, Port>,
    bytes: usize,
}

impl Ports {
    pub const fn new() -> Self {
        Self {
            bound: BTreeMap::new(),
            bytes: 0,
        }
    }

    pub fn owner(&self, port: u16) -> Option<Owner> {
        self.bound.get(&port).map(|bound| bound.owner)
    }

    pub fn held_by(&self, owner: Owner) -> usize {
        let held = self.bound.values().filter(|port| port.owner == owner);
        held.count()
    }

    /// Binds `port`, which nobody has.
    pub fn bind(&mut self, owner: Owner, port: u16) {
        let bound = Port {
            owner,
            waiting: VecDeque::new(),
            bytes: 0,
            dropped: 0,
        };
        self.bound.insert(port, bound);
    }

    /// Lets go of the ports that `stays` is false for, and of what waits there.
    pub fn retain(&mut self, mut stays: impl FnMut(u16, Owner) -> bool) {
        self.bound.retain(|number, port| {
            let kept = stays(*number, port.owner);
            if !kept {
                self.bytes = self.bytes.saturating_sub(port.bytes);
            }
            kept
        });
    }

    /// Keeps a message that came to `port`, if it is bound and there is room.
    pub fn put(&mut self, port: u16, from: (Address, u16), data: &[u8]) {
        let Some(port) = self.bound.get_mut(&port) else {
            return;
        };
        let (after, in_all) = (
            port.bytes.saturating_add(cost(data)),
            self.bytes.saturating_add(cost(data)),
        );
        let fits = after <= MIN_WAITING || in_all <= MAX_WAITING_IN_ALL;
        if after > MAX_WAITING || !fits {
            port.dropped = port.dropped.saturating_add(1);
            return;
        }
        (port.bytes, self.bytes) = (after, in_all);
        let data = data.to_vec();
        port.waiting.push_back(Message { from, data });
    }

    /// The first message that waits on `port`.
    pub fn first(&self, port: u16) -> Option<((Address, u16), &[u8])> {
        let message = self.bound.get(&port)?.waiting.front()?;
        Some((message.from, &message.data))
    }

    /// Lets go of the first message that waits on `port`.
    pub fn drop_first(&mut self, port: u16) {
        if let Some(port) = self.bound.get_mut(&port)
            && let Some(message) = port.waiting.pop_front()
        {
            port.bytes = port.bytes.saturating_sub(cost(&message.data));
            self.bytes = self.bytes.saturating_sub(cost(&message.data));
            if port.waiting.len() < port.waiting.capacity() / 4 {
                let places = port.waiting.len().saturating_mul(2);
                port.waiting.shrink_to(places.max(FEW));
            }
        }
    }

    /// How many messages to `port` were dropped since the last time it was
    /// asked.
    pub fn take_dropped(&mut self, port: u16) -> u32 {
        let port = self.bound.get_mut(&port);
        port.map_or(0, |port| core::mem::take(&mut port.dropped))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FROM: (Address, u16) = ([10, 0, 2, 2], 99);
    const LARGE: [u8; 1472] = [0; 1472];

    fn fill(ports: &mut Ports, port: u16) -> usize {
        let mut kept: usize = 0;
        while ports.take_dropped(port) == 0 {
            ports.put(port, FROM, &LARGE);
            kept = kept.saturating_add(1);
        }
        kept.saturating_sub(1)
    }

    #[test]
    fn a_port_keeps_so_much_and_counts_what_it_drops() {
        let mut ports = Ports::new();
        ports.bind(1, 7);
        assert_eq!(fill(&mut ports, 7), MAX_WAITING / cost(&LARGE));
        for _ in 0..10 {
            ports.put(7, FROM, &LARGE);
        }
        assert_eq!((ports.take_dropped(7), ports.take_dropped(7)), (10, 0));
        ports.drop_first(7);
        ports.put(7, FROM, b"last");
        assert_eq!(ports.take_dropped(7), 0);
        ports.put(9, FROM, b"nobody");
        assert_eq!(ports.first(9), None);
        assert_eq!(ports.take_dropped(9), 0);
    }

    #[test]
    fn a_port_gives_back_the_memory_of_what_was_taken() {
        let mut ports = Ports::new();
        ports.bind(1, 7);
        for _ in 0..1000 {
            ports.put(7, FROM, b"");
        }
        let places = |ports: &Ports| ports.bound[&7].waiting.capacity();
        let most = places(&ports);
        for _ in most / 4..1000 {
            ports.drop_first(7);
        }
        assert_eq!(places(&ports), most);
        ports.drop_first(7);
        assert!(places(&ports) < most / 2 + FEW, "{}", places(&ports));
        for _ in 0..most / 4 {
            ports.drop_first(7);
        }
        assert!(places(&ports) < 4 * FEW + 4, "{}", places(&ports));
    }

    #[test]
    fn empty_messages_take_room_too() {
        let mut ports = Ports::new();
        ports.bind(1, 7);
        for _ in 0..=MAX_WAITING / RECORD {
            ports.put(7, FROM, b"");
        }
        assert_eq!(ports.take_dropped(7), 1);
    }

    #[test]
    fn full_ports_leave_each_of_the_others_its_least() {
        let mut ports = Ports::new();
        for port in 1..=6 {
            ports.bind(1, port);
        }
        for port in 1..=4 {
            fill(&mut ports, port);
        }
        let least = MIN_WAITING / cost(&LARGE);
        let fifth = fill(&mut ports, 5);
        assert!((least..2 * least).contains(&fifth), "{fifth}");
        assert_eq!(fill(&mut ports, 6), least);
        ports.retain(|port, _| port > 4);
        assert_eq!(fill(&mut ports, 6), MAX_WAITING / cost(&LARGE) - least);
        ports.retain(|_, _| false);
        assert_eq!(ports.bytes, 0);
    }

    #[test]
    fn millions_of_messages_never_take_more_than_the_ports_may_keep() {
        const { assert!(MAX_WAITING_IN_ALL < 100 * MIN_WAITING) };
        let absurd = if cfg!(miri) { 2000 } else { 3_000_000 };
        let mut ports = Ports::new();
        let bound = 1..=100_u16;
        for port in bound.clone() {
            ports.bind(1, port);
        }
        for port in bound.cycle().take(absurd) {
            ports.put(port, FROM, &LARGE);
        }
        let most = ports.bound.values().map(|port| port.bytes).max();
        assert!(most.is_some_and(|most| most <= MAX_WAITING));
        let (each, least) = (absurd / 100, MIN_WAITING / cost(&LARGE));
        assert_eq!(ports.bytes, 100 * least * cost(&LARGE));
        ports.retain(|port, _| port == 7);
        assert_eq!(
            usize::try_from(ports.take_dropped(7)),
            Ok(each.saturating_sub(least))
        );
        assert_eq!(
            fill(&mut ports, 7).saturating_add(least),
            MAX_WAITING / cost(&LARGE)
        );
    }
}
