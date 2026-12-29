//! The ring itself. `lib.rs` picks the atomics; the Loom crate (loom/)
//! includes this same file with Loom's atomics to explore interleavings.
//!
//! Attack: `fuzz ring_ops`,
//! `libs/ring/src/proofs.rs::hostile_shared_words_never_break_the_ring`,
//! `loom/src/tests.rs::racing_producers_lose_nothing_and_never_tear_a_message`

use core::convert::Infallible;

use adkos_bytes::le;

use super::{AtomicU32, Ordering};

pub(crate) const HEAD: usize = 0;
pub(crate) const LOCK: usize = 1;
pub(crate) const TAIL: usize = 16;
pub(crate) const DATA: usize = 32;

#[derive(Debug, Clone, Copy)]
pub struct Ring<'a> {
    head: &'a AtomicU32,
    lock: &'a AtomicU32,
    tail: &'a AtomicU32,
    data: &'a [AtomicU32],
}

impl<'a> Ring<'a> {
    #[must_use]
    pub fn new(words: &'a [AtomicU32]) -> Option<Self> {
        let available = words.len().checked_sub(DATA)?;
        if available < 2 {
            return None;
        }
        let capacity = 1 << available.ilog2();
        Some(Self {
            head: words.get(HEAD)?,
            lock: words.get(LOCK)?,
            tail: words.get(TAIL)?,
            data: words.get(DATA..DATA.checked_add(capacity)?)?,
        })
    }

    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.data.len().saturating_sub(1).saturating_mul(4)
    }

    /// The word at `position`, wrapped into `data`.
    #[expect(
        clippy::indexing_slicing,
        reason = "`data` has a power-of-two length, so the mask keeps the index inside"
    )]
    fn word(&self, position: u32) -> &AtomicU32 {
        &self.data[position as usize & self.data.len().wrapping_sub(1)]
    }

    fn used(&self, head: u32, tail: u32) -> Option<u32> {
        Some(head.wrapping_sub(tail)).filter(|&used| used as usize <= self.data.len())
    }

    /// Fails at once when the ring is full, corrupt, or another producer
    /// holds the lock; it never waits.
    #[must_use]
    pub fn push(&self, message: &[u8]) -> bool {
        self.push_and_tell(message, || Ok::<(), Infallible>(())) == Ok(true)
    }

    /// Pushes `message`, false when [`Ring::push`] would fail, and then calls
    /// `tell`, which tells the consumer. When that fails the message is taken
    /// back, so a push that failed leaves nothing for a later one to bring
    /// out, unless the consumer took it untold, which counts as told. The
    /// consumer must pop once each time it is told: one that looks for itself
    /// may break the ring by popping what is being taken back.
    pub fn push_and_tell<E>(
        &self,
        message: &[u8],
        tell: impl FnOnce() -> Result<(), E>,
    ) -> Result<bool, E> {
        let Ok(length) = u32::try_from(message.len()) else {
            return Ok(false);
        };
        if self
            .lock
            .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            return Ok(false);
        }
        let sent = match self.publish(message, length) {
            Some(start) => tell()
                .or_else(|error| self.take_back(start).map_or(Ok(()), |()| Err(error)))
                .map(|()| true),
            None => Ok(false),
        };
        self.lock.store(0, Ordering::Release);
        sent
    }

    /// Takes back the last message, which starts at `start`, or `None` when
    /// the consumer already has it.
    fn take_back(&self, start: u32) -> Option<()> {
        self.used(start, self.tail.load(Ordering::Acquire))?;
        self.head.store(start, Ordering::Release);
        Some(())
    }

    /// Where the message now starts, or `None` when it does not fit.
    fn publish(&self, message: &[u8], length: u32) -> Option<u32> {
        let need = length.div_ceil(4).saturating_add(1);
        let head = self.head.load(Ordering::Relaxed);
        let tail = self.tail.load(Ordering::Acquire);
        let used = self.used(head, tail)?;
        if need as usize > self.data.len().saturating_sub(used as usize) {
            return None;
        }
        for (step, chunk) in (1..).zip(message.chunks(4)) {
            let mut word = [0; 4];
            for (to, from) in word.iter_mut().zip(chunk) {
                *to = *from;
            }
            self.word(head.wrapping_add(step))
                .store(le::u32(word), Ordering::Relaxed);
        }
        self.word(head).store(length, Ordering::Relaxed);
        self.head.store(head.wrapping_add(need), Ordering::Release);
        Some(head)
    }

    /// Only one consumer may pop from a ring.
    #[must_use]
    pub fn pop(&self, out: &mut [u8]) -> Option<usize> {
        let tail = self.tail.load(Ordering::Relaxed);
        let head = self.head.load(Ordering::Acquire);
        let used = self.used(head, tail).filter(|&used| used > 0)?;
        let length = self.word(tail).load(Ordering::Relaxed);
        let need = length.div_ceil(4).saturating_add(1);
        let length = usize::try_from(length).ok()?;
        if need > used {
            return None;
        }
        let out = out.get_mut(..length)?;
        for (step, chunk) in (1..).zip(out.chunks_mut(4)) {
            let word = self
                .word(tail.wrapping_add(step))
                .load(Ordering::Relaxed)
                .to_le_bytes();
            for (to, from) in chunk.iter_mut().zip(word) {
                *to = from;
            }
        }
        self.tail.store(tail.wrapping_add(need), Ordering::Release);
        Some(length)
    }
}
