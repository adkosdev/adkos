//! Passing a handle in a message in two steps (§5.1): take it out of the
//! sender's table under the process lock, then put it in the message under
//! the channel lock, and put it back if the send fails. Every interleaving
//! with the receiver closing the channel and the sender ending is walked;
//! the handle must end in exactly one live place or be destroyed, never in
//! the table of a process that has ended.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    SenderTable,
    InFlight,
    Queued,
    Destroyed,
}

#[derive(Clone, Copy, Debug)]
pub struct State {
    pub handle: Place,
    pub sender_alive: bool,
    pub channel_open: bool,
    /// Whether the put-back checks, under the process lock, that the
    /// sender still lives, and destroys the handle if not.
    pub checked_put_back: bool,
    send_step: u8,
    close_done: bool,
    exit_done: bool,
}

impl State {
    #[must_use]
    pub const fn new(checked_put_back: bool) -> Self {
        Self {
            handle: Place::SenderTable,
            sender_alive: true,
            channel_open: true,
            checked_put_back,
            send_step: 0,
            close_done: false,
            exit_done: false,
        }
    }

    /// One locked step of the sender: take, push or fail, put back.
    fn send(&mut self) {
        match self.send_step {
            0 if self.sender_alive && self.handle == Place::SenderTable => {
                self.handle = Place::InFlight;
                self.send_step = 1;
            }
            0 => self.send_step = 3,
            1 if self.channel_open => {
                self.handle = Place::Queued;
                self.send_step = 3;
            }
            1 => self.send_step = 2,
            2 => {
                self.handle = if self.checked_put_back && !self.sender_alive {
                    Place::Destroyed
                } else {
                    Place::SenderTable
                };
                self.send_step = 3;
            }
            _ => {}
        }
    }

    /// The receiver closes the channel: what it held is destroyed.
    fn close(&mut self) {
        self.channel_open = false;
        if self.handle == Place::Queued {
            self.handle = Place::Destroyed;
        }
        self.close_done = true;
    }

    /// The sender ends: its table is destroyed.
    fn exit(&mut self) {
        self.sender_alive = false;
        if self.handle == Place::SenderTable {
            self.handle = Place::Destroyed;
        }
        self.exit_done = true;
    }

    fn done(&self) -> bool {
        self.send_step == 3 && self.close_done && self.exit_done
    }

    /// The handle is somewhere it will be found and closed.
    #[must_use]
    pub fn sound(&self) -> bool {
        match self.handle {
            Place::SenderTable => self.sender_alive,
            Place::Queued => self.channel_open,
            Place::Destroyed => true,
            Place::InFlight => false,
        }
    }
}

/// Every final state over all interleavings of the three actors.
#[must_use]
pub fn every_end(start: State) -> Vec<State> {
    if start.done() {
        return vec![start];
    }
    let mut ends = Vec::new();
    if start.send_step < 3 {
        let mut next = start;
        next.send();
        ends.extend(every_end(next));
    }
    if !start.close_done {
        let mut next = start;
        next.close();
        ends.extend(every_end(next));
    }
    if !start.exit_done {
        let mut next = start;
        next.exit();
        ends.extend(every_end(next));
    }
    ends
}

#[cfg(test)]
mod tests {
    use super::{State, every_end};

    #[test]
    fn putting_a_handle_back_into_an_ended_process_leaks_it() {
        let leaks = every_end(State::new(false)).iter().filter(|end| !end.sound()).count();
        assert!(leaks > 0);
    }

    #[test]
    fn a_put_back_that_checks_the_sender_destroys_or_keeps_the_handle_soundly() {
        let ends = every_end(State::new(true));
        assert!(ends.iter().all(State::sound), "{:?}", ends.iter().find(|e| !e.sound()));
    }
}
