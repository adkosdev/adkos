//! Message slots (§5.2): each process owns a pool of fixed-size slots,
//! charged to its quota; sending takes one from the sender's pool and
//! receiving gives it back. A channel holds at most `cap` pending messages.

use std::collections::VecDeque;

pub type Pid = usize;
pub type Chan = usize;

/// What happens to a sender's slots still queued somewhere when it ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnExit {
    /// The pool's memory goes back at once and the next process reuses it.
    FreePool,
    /// The pool lives until every slot in flight is received or dropped,
    /// charged to the parent, as the kernel charges queued messages today.
    KeepPool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    WouldBlock,
    PeerClosed,
}

#[derive(Clone, Copy)]
struct Slot {
    owner: Pid,
    data: u64,
}

struct Proc {
    alive: bool,
    free: Vec<usize>,
}

struct Channel {
    receiver: Pid,
    open: bool,
    inbox: VecDeque<(usize, Pid)>,
    /// Event bits raised and not yet taken: they merge, so they need no slot.
    events: u64,
}

pub struct Kernel {
    arena: Vec<Slot>,
    unused: Vec<usize>,
    procs: Vec<Proc>,
    channels: Vec<Channel>,
    cap: usize,
    on_exit: OnExit,
}

impl Kernel {
    #[must_use]
    pub fn new(cap: usize, on_exit: OnExit) -> Self {
        Self {
            arena: Vec::new(),
            unused: Vec::new(),
            procs: Vec::new(),
            channels: Vec::new(),
            cap,
            on_exit,
        }
    }

    /// A process with `slots` message slots, taken from memory freed by
    /// ended processes first.
    pub fn spawn(&mut self, slots: usize) -> Pid {
        let pid = self.procs.len();
        let free = (0..slots)
            .map(|_| {
                let slot = Slot { owner: pid, data: 0 };
                if let Some(at) = self.unused.pop() {
                    self.arena[at] = slot;
                    at
                } else {
                    self.arena.push(slot);
                    self.arena.len() - 1
                }
            })
            .collect();
        self.procs.push(Proc { alive: true, free });
        pid
    }

    pub fn channel(&mut self, receiver: Pid) -> Chan {
        self.channels.push(Channel {
            receiver,
            open: true,
            inbox: VecDeque::new(),
            events: 0,
        });
        self.channels.len() - 1
    }

    pub fn send(&mut self, from: Pid, to: Chan, data: u64) -> Result<(), Error> {
        let channel = &self.channels[to];
        if !channel.open || !self.procs[channel.receiver].alive {
            return Err(Error::PeerClosed);
        }
        if channel.inbox.len() >= self.cap {
            return Err(Error::WouldBlock);
        }
        let at = self.procs[from].free.pop().ok_or(Error::WouldBlock)?;
        self.arena[at].data = data;
        self.channels[to].inbox.push_back((at, from));
        Ok(())
    }

    /// Raises event `bits` on `chan`, as a notification: raising a bit
    /// already raised merges with it, so a receiver that never reads holds
    /// nothing of the sender's.
    pub fn notify(&mut self, to: Chan, bits: u64) -> Result<(), Error> {
        let channel = &mut self.channels[to];
        if !channel.open {
            return Err(Error::PeerClosed);
        }
        channel.events |= bits;
        Ok(())
    }

    /// Takes the raised event bits of `chan`.
    pub fn take_events(&mut self, chan: Chan) -> u64 {
        std::mem::take(&mut self.channels[chan].events)
    }

    /// Takes the oldest message of `chan`, gives its slot back to its
    /// sender, and answers what it carried.
    pub fn receive(&mut self, chan: Chan) -> Option<u64> {
        let (at, sender) = self.channels[chan].inbox.pop_front()?;
        let data = self.arena[at].data;
        self.give_back(at, sender);
        Some(data)
    }

    fn give_back(&mut self, at: usize, sender: Pid) {
        if self.procs[sender].alive {
            self.procs[sender].free.push(at);
        } else if self.on_exit == OnExit::KeepPool {
            self.unused.push(at);
        }
    }

    /// Ends `pid`: its channels close and drop what they held.
    pub fn exit(&mut self, pid: Pid) {
        self.procs[pid].alive = false;
        let free = std::mem::take(&mut self.procs[pid].free);
        self.unused.extend(free);
        if self.on_exit == OnExit::FreePool {
            let in_flight = self.in_flight_of(pid);
            self.unused.extend(in_flight);
        }
        for chan in 0..self.channels.len() {
            if self.channels[chan].receiver == pid {
                self.channels[chan].open = false;
                while let Some((at, sender)) = self.channels[chan].inbox.pop_front() {
                    self.give_back(at, sender);
                }
            }
        }
    }

    fn in_flight_of(&self, pid: Pid) -> Vec<usize> {
        self.channels
            .iter()
            .flat_map(|channel| channel.inbox.iter())
            .filter(|(_, sender)| *sender == pid)
            .map(|(at, _)| *at)
            .collect()
    }

    /// Writes into every free slot of `pid`, as a process filling its
    /// messages before sending would.
    pub fn scribble(&mut self, pid: Pid, data: u64) {
        for &at in &self.procs[pid].free {
            self.arena[at].data = data;
        }
    }

    /// Slots charged to live processes plus slots in flight plus memory
    /// returned: every slot ever made, each counted once.
    #[must_use]
    pub fn accounted(&self) -> bool {
        let mut seen = vec![0u8; self.arena.len()];
        let live = self.procs.iter().flat_map(|proc| proc.free.iter());
        let queued = self.channels.iter().flat_map(|c| c.inbox.iter().map(|(at, _)| at));
        for &at in live.chain(queued).chain(self.unused.iter()) {
            seen[at] += 1;
        }
        seen.iter().all(|&count| count == 1)
    }

    #[must_use]
    pub fn owner(&self, at: usize) -> Pid {
        self.arena[at].owner
    }
}

#[cfg(test)]
mod tests;
