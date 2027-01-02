//! The memory of the packets that a card receives, and what its driver says
//! came in it.
//!
//! Attack: `user/src/network_client/slots.rs::a_driver_that_lies_about_a_packet_is_found_out`

use alloc::collections::VecDeque;
use core::ops::Range;

use adkos_protocols::network_queue::Received;

use super::{SLOT, SLOTS};

/// Whose turn each slot of a queue that receives is.
#[derive(Debug, Default)]
pub(super) struct Slots {
    /// Filled by the card and not read yet, with the length of each packet.
    pub(super) filled: VecDeque<(usize, usize)>,
    /// The next one that the card fills.
    next: usize,
    /// How many the card has, in a row from `next`.
    pub(super) posted: usize,
}

impl Slots {
    /// Takes what the driver says it received, or `None` if it cannot be.
    fn take(&mut self, received: &Received, longest: usize) -> Option<()> {
        let length = usize::try_from(received.length).ok()?;
        let right = usize::try_from(received.posted) == Ok(self.next)
            && length <= longest.min(SLOT)
            && !received.more;
        self.posted = self.posted.checked_sub(1).filter(|_| right)?;
        self.filled.push_back((self.next, length));
        self.next = self.next.wrapping_add(1) % SLOTS;
        Some(())
    }

    /// How many are not free.
    fn held(&self) -> usize {
        self.filled.len().saturating_add(self.posted)
    }

    /// Whether at least half are free, so that the card is given many at once.
    pub(super) fn half_free(&self) -> bool {
        self.held() <= SLOTS / 2
    }

    /// The slots that the card can have again, in a row.
    pub(super) fn free(&self) -> Range<usize> {
        let first = self.next.wrapping_add(self.posted) % SLOTS;
        let count = SLOTS
            .saturating_sub(self.held())
            .min(SLOTS.saturating_sub(first));
        first..first.saturating_add(count)
    }

    /// Notes that the card has `slots`, which [`Self::free`] said.
    pub(super) fn post(&mut self, slots: &Range<usize>) {
        self.posted = self.posted.saturating_add(slots.len());
    }

    /// Takes a list of packets, and says whether it can be true: it is not
    /// empty, as memory is posted before packets are waited for.
    pub(super) fn take_all(&mut self, packets: &[Received], longest: usize) -> bool {
        let taken = |received| self.take(received, longest).is_some();
        !packets.is_empty() && packets.iter().all(taken)
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use super::*;

    fn give(slots: &mut Slots) -> Range<usize> {
        let free = slots.free();
        slots.post(&free);
        free
    }

    fn received(posted: u32, length: u32) -> Received {
        Received::default().with_posted(posted).with_length(length)
    }

    #[test]
    fn memory_goes_to_the_card_and_back_in_order() {
        let mut slots = Slots::default();
        assert_eq!((give(&mut slots), give(&mut slots)), (0..32, 0..0));
        let list: Vec<Received> = (0..10).map(|slot| received(slot, 60)).collect();
        assert!(slots.take_all(&list, 1514));
        assert!(
            slots.free().is_empty(),
            "packets not read keep their memory"
        );
        for slot in 0..10 {
            assert_eq!(slots.filled.pop_front(), Some((slot, 60)));
        }
        assert_eq!((give(&mut slots), give(&mut slots)), (0..10, 10..10));
        let list: Vec<Received> = (10..32).chain(0..2).map(|slot| received(slot, 1)).collect();
        assert!(slots.take_all(&list, 1514));
        slots.filled.clear();
        assert_eq!((give(&mut slots), give(&mut slots)), (10..32, 0..2));
    }

    #[test]
    fn half_are_free_until_more_than_half_are_held() {
        let mut slots = Slots::default();
        assert!(slots.half_free());
        slots.post(&(0..SLOTS / 2));
        assert!(slots.take_all(&[received(0, 60)], 1514));
        assert!(slots.half_free(), "one filled and the others posted");
        let next = SLOTS / 2;
        slots.post(&(next..next + 1));
        assert!(!slots.half_free());
    }

    #[test]
    fn a_driver_that_lies_about_a_packet_is_found_out() {
        let lies: [&[Received]; 8] = [
            &[],
            &[received(1, 60)],
            &[received(u32::MAX, 60)],
            &[received(0, 1515)],
            &[received(0, u32::MAX)],
            &[received(0, 60).with_more(true)],
            &[received(0, 60), received(0, 60)],
            &[received(0, 60), received(2, 60)],
        ];
        for lie in lies {
            let mut slots = Slots::default();
            give(&mut slots);
            assert!(!slots.take_all(lie, 1514), "{lie:?}");
        }
        let mut slots = Slots::default();
        assert!(!slots.take_all(&[received(0, 60)], 1514), "nothing posted");
        give(&mut slots);
        assert!(
            !slots.take_all(&[received(0, 2049)], usize::MAX),
            "past its slot"
        );
        let whole: Vec<Received> = (0..33).map(|slot| received(slot % 32, 60)).collect();
        let mut slots = Slots::default();
        give(&mut slots);
        assert!(!slots.take_all(&whole, 1514), "more than was posted");
    }
}
