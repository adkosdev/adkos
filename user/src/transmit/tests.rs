extern crate std;

use std::vec::Vec;

use super::*;

/// A card that reads the memory only when it sends a frame, as DMA does, and
/// sends none while `stalled`.
#[derive(Default)]
struct Card {
    memory: Vec<u8>,
    offered: usize,
    reported: usize,
    stalled: bool,
    refuses: bool,
    wire: Vec<Vec<u8>>,
}

impl Outgoing for Card {
    fn offer(&mut self, frame: &[u8]) -> Result<(), Error> {
        if self.refuses {
            return Err(Error::BadAddress);
        }
        self.memory = frame.to_vec();
        self.offered = self.offered.saturating_add(1);
        Ok(())
    }

    fn sent(&mut self) -> bool {
        while !self.stalled && self.wire.len() < self.offered {
            self.wire.push(self.memory.clone());
        }
        let sent = self.reported < self.wire.len();
        self.reported = self.reported.saturating_add(usize::from(sent));
        sent
    }
}

#[test]
fn frames_the_card_sends_in_time_leave_in_order() {
    let mut card = Card::default();
    let mut transmitter = Transmitter::default();
    assert_eq!(transmitter.send(&mut card, b"one"), Ok(()));
    assert_eq!(transmitter.send(&mut card, b"two"), Ok(()));
    assert_eq!(card.wire, [b"one", b"two"]);
}

/// A frame that took too long leaves whole when the card goes on, not
/// replaced by a later one, and its late report is taken for no other.
#[test]
fn a_late_frame_leaves_whole_and_its_report_counts_for_no_other() {
    let mut card = Card {
        stalled: true,
        ..Card::default()
    };
    let mut transmitter = Transmitter::default();
    for frame in [&b"first"[..], b"second"] {
        assert_eq!(transmitter.send(&mut card, frame), Err(Error::WouldBlock));
    }
    card.stalled = false;
    assert_eq!(transmitter.send(&mut card, b"third"), Ok(()));
    assert_eq!(card.wire, [&b"first"[..], b"third"]);
    assert_eq!(card.reported, 2);
}

#[test]
fn a_frame_the_card_was_not_offered_holds_up_no_other() {
    let mut card = Card {
        refuses: true,
        ..Card::default()
    };
    let mut transmitter = Transmitter::default();
    let lost = transmitter.send(&mut card, b"lost");
    assert_eq!(lost, Err(Error::BadAddress));
    card.refuses = false;
    assert_eq!(transmitter.send(&mut card, b"next"), Ok(()));
    assert_eq!(card.wire, [b"next"]);
}
