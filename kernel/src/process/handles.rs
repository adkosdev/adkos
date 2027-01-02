//! Attack: `mutants kernel/src/process/*.rs`,
//! `kernel/src/process/fuzz.rs::random_system_calls_never_panic_or_leak`

use alloc::vec::Vec;

use super::{Error, FOREVER, Rights};
use crate::speculation::index_within;

pub type Entry<T> = (T, Rights, u64);

/// The bits of a handle that name its slot. A launch and a new channel give
/// two handles in one word, so a handle fits in 31 bits, and the pair stays
/// below the error range: the slot in the low bits, then its generation.
const SLOT_BITS: u32 = 15;
const SLOT_MASK: u64 = MAX_HANDLES as u64 - 1;

/// The most handles any process holds, whatever its quota.
pub const MAX_HANDLES: usize = 1 << SLOT_BITS;

/// A place for one handle. Its generation goes up each time it is emptied,
/// so a closed handle names nothing until the generation comes round again,
/// 65,536 uses of the same slot later.
#[derive(Debug)]
pub struct Slot<T> {
    entry: Option<Entry<T>>,
    generation: u16,
}

impl<T> Slot<T> {
    /// Takes the entry if `wanted` holds for it, and ends its handle.
    fn empty_if(&mut self, wanted: impl FnOnce(&mut Entry<T>) -> bool) -> Option<Entry<T>> {
        let taken = self.entry.take_if(wanted)?;
        self.generation = self.generation.wrapping_add(1);
        Some(taken)
    }
}

/// The handle of slot `index` at `generation`.
const fn number(index: usize, generation: u16) -> u64 {
    ((generation as u64) << SLOT_BITS).saturating_add(index as u64)
}

/// The slot a handle names, and its generation. A value past the handles
/// has a generation no slot reaches.
const fn split(handle: u64) -> (u64, u64) {
    (handle & SLOT_MASK, handle >> SLOT_BITS)
}

/// A process's handles: each entry holds the object, its rights and when it
/// expires, in the slot its handle names. The first handles of a new table
/// are 0, 1, 2 and so on, which is how a program finds those it starts with.
///
/// Invariant: `held` is the number of occupied slots; `check_count` asserts
/// it in debug builds whenever a slot changes. `held` stays within `limit`
/// except while a failed launch puts back the handles it moved, or a process
/// receives handles still charged to itself: `place` does not check `limit`,
/// and the handles lent come back right after through `repay`.
#[derive(Debug)]
pub struct Table<T> {
    slots: Vec<Slot<T>>,
    /// The handles the process holds now.
    held: usize,
    /// The most it may hold: its quota, less what it lent to programs it
    /// started.
    limit: usize,
}

impl<T: Copy> Table<T> {
    pub fn new(limit: usize) -> Self {
        Self {
            slots: Vec::new(),
            held: 0,
            limit: limit.min(MAX_HANDLES),
        }
    }

    pub fn get(&self, handle: u64) -> Option<(T, Rights)> {
        self.entry(handle)
            .map(|(object, rights, _)| (object, rights))
    }

    #[expect(
        clippy::indexing_slicing,
        reason = "`index_within` returns an index below the length"
    )]
    pub fn entry(&self, handle: u64) -> Option<Entry<T>> {
        let (index, generation) = split(handle);
        let slot = &self.slots[index_within(index, self.slots.len())?];
        slot.entry
            .filter(|_| u64::from(slot.generation) == generation)
    }

    pub fn check(&self, handle: u64, needed: Rights) -> Result<(T, Rights), Error> {
        let (object, rights) = self.get(handle).ok_or(Error::BadHandle)?;
        if rights.contains(needed) {
            Ok((object, rights))
        } else {
            Err(Error::AccessDenied)
        }
    }

    pub const fn held(&self) -> usize {
        self.held
    }

    pub const fn limit(&self) -> usize {
        self.limit
    }

    pub const fn spare(&self) -> usize {
        self.limit.saturating_sub(self.held)
    }

    pub fn lend(&mut self, count: usize) -> bool {
        let lent = count <= self.spare();
        if lent {
            self.limit = self.limit.saturating_sub(count);
        }
        lent
    }

    /// Checks the invariant in debug builds. Kani leaves it out: counting
    /// the slots is a loop over a vector of symbolic length, which the
    /// solver cannot bound, and the handle proofs check `held` themselves.
    fn check_count(&self) {
        #[cfg(not(kani))]
        debug_assert_eq!(
            self.held,
            self.entries().count(),
            "held must count the occupied slots"
        );
    }

    pub const fn repay(&mut self, count: usize) {
        self.limit = self.limit.saturating_add(count);
    }

    /// The entries of the occupied slots.
    fn entries(&self) -> impl Iterator<Item = &Entry<T>> {
        self.slots.iter().filter_map(|slot| slot.entry.as_ref())
    }

    /// The handle in slot `index`.
    #[cfg(test)]
    pub fn in_slot(&self, index: u64) -> Option<u64> {
        let index = usize::try_from(index).ok()?;
        let slot = self.slots.get(index)?;
        slot.entry.map(|_| number(index, slot.generation))
    }

    /// The handles the next entries get, in order, when each is put at its own
    /// with [`insert_at`](Self::insert_at). Whether there is
    /// [`spare`](Self::spare) room for them is the caller's to check.
    pub fn vacancies(&self) -> impl Iterator<Item = u64> {
        let free = self.slots.iter().enumerate();
        free.filter(|(_, slot)| slot.entry.is_none())
            .map(|(index, slot)| number(index, slot.generation))
            .chain((self.slots.len()..MAX_HANDLES).map(|index| number(index, 0)))
    }

    pub fn insert(&mut self, entry: Entry<T>) -> Option<u64> {
        let handle = self.vacancies().next().filter(|_| self.spare() > 0)?;
        self.insert_at(handle, entry).then_some(handle)
    }

    /// Puts `entry` under `handle`, the next of the
    /// [`vacancies`](Self::vacancies).
    pub fn insert_at(&mut self, handle: u64, entry: Entry<T>) -> bool {
        if split(handle).0 == self.slots.len() as u64 {
            self.slots.push(Slot {
                entry: None,
                generation: 0,
            });
        }
        self.place(handle, entry)
    }

    /// Puts `entry` back under `handle`, if its slot is empty.
    pub fn place(&mut self, handle: u64, (object, rights, until): Entry<T>) -> bool {
        let (index, generation) = split(handle);
        let index = index_within(index, self.slots.len());
        let slot = index.and_then(|index| self.slots.get_mut(index));
        let (Some(slot), Ok(generation)) = (slot, u16::try_from(generation)) else {
            return false;
        };
        if slot.entry.is_some() {
            return false;
        }
        *slot = Slot {
            entry: Some((object, rights.held(), until)),
            generation,
        };
        self.held = self.held.saturating_add(1);
        self.check_count();
        true
    }

    #[expect(
        clippy::indexing_slicing,
        reason = "`index_within` returns an index below the length"
    )]
    pub fn take(&mut self, handle: u64) -> Option<Entry<T>> {
        self.entry(handle)?;
        let index = index_within(split(handle).0, self.slots.len())?;
        let taken = self.slots[index].empty_if(|_| true)?;
        self.held = self.held.saturating_sub(1);
        self.check_count();
        Some(taken)
    }

    pub fn duplicate(&mut self, handle: u64, rights: Rights, expires: u64) -> Result<u64, Error> {
        let (object, held, until) = self.entry(handle).ok_or(Error::BadHandle)?;
        if !held.contains(Rights::DUPLICATE.with(rights)) {
            return Err(Error::AccessDenied);
        }
        self.insert((object, rights, until.min(expires)))
            .ok_or(Error::NoMemory)
    }

    /// Leaves `handle` with `rights` alone, all of which it must have, until
    /// `expires` at the latest.
    pub fn narrow(&mut self, handle: u64, rights: Rights, expires: u64) -> Result<(), Error> {
        let (object, _) = self.check(handle, rights)?;
        let (_, _, until) = self.take(handle).ok_or(Error::BadHandle)?;
        self.place(handle, (object, rights, until.min(expires)));
        Ok(())
    }

    pub fn expire(&mut self, now: u64) -> Vec<T> {
        self.take_slots(|_, slot| {
            let until = slot.entry.as_ref().map(|&(_, _, until)| until);
            until.is_some_and(|until| until <= now && until != FOREVER)
        })
    }

    /// How many handles the table has given, when none was closed yet.
    pub const fn given(&self) -> usize {
        self.slots.len()
    }

    /// Ends every handle but those of the `first` ones that are still held.
    pub fn take_later(&mut self, first: usize) -> Vec<T> {
        self.take_slots(|index, slot| index >= first || slot.generation != 0)
    }

    fn take_slots(&mut self, mut wanted: impl FnMut(usize, &Slot<T>) -> bool) -> Vec<T> {
        let mut taken = Vec::new();
        for (index, slot) in self.slots.iter_mut().enumerate() {
            let wanted = wanted(index, slot);
            if let Some((object, _, _)) = slot.empty_if(|_| wanted) {
                taken.push(object);
            }
        }
        self.held = self.held.saturating_sub(taken.len());
        self.check_count();
        taken
    }

    pub fn next_expiry(&self) -> u64 {
        self.entries()
            .fold(FOREVER, |next, &(_, _, until)| next.min(until))
    }

    pub fn close(&mut self, handle: u64) -> Result<T, Error> {
        self.take(handle)
            .map(|(object, _, _)| object)
            .ok_or(Error::BadHandle)
    }

    pub fn objects(&self) -> impl Iterator<Item = T> + '_ {
        self.entries().map(|&(object, _, _)| object)
    }

    pub fn drain(&mut self) -> impl Iterator<Item = T> + '_ {
        self.held = 0;
        self.slots
            .drain(..)
            .filter_map(|slot| slot.entry)
            .map(|(object, _, _)| object)
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, FOREVER, MAX_HANDLES, Rights, Table};

    #[test]
    fn a_closed_handle_stays_refused_while_its_slot_is_reused() {
        let mut table = Table::new(1);
        let first = table.insert((0, Rights::ALL, FOREVER)).unwrap();
        assert_eq!(table.close(first), Ok(0));
        for object in 1..1000 {
            let next = table.insert((object, Rights::ALL, FOREVER)).unwrap();
            assert_ne!(next, first);
            assert_eq!(table.entry(first), None);
            assert_eq!(table.close(first), Err(Error::BadHandle));
            assert_eq!(
                table.duplicate(first, Rights::ALL, FOREVER),
                Err(Error::BadHandle)
            );
            assert_eq!(table.close(next), Ok(object));
        }
        assert_eq!(table.slots.len(), 1);
    }

    #[test]
    fn an_expired_handle_stays_refused_once_its_slot_is_reused() {
        let mut table = Table::new(1);
        let brief = table.insert((1, Rights::ALL, 5)).unwrap();
        assert_eq!(table.expire(5), [1]);
        let next = table.insert((2, Rights::ALL, FOREVER)).unwrap();
        assert_eq!(
            (table.get(brief), table.get(next)),
            (None, Some((2, Rights::ALL)))
        );
    }

    #[test]
    fn a_handle_put_back_has_its_old_number() {
        let mut table = Table::new(2);
        let handle = table.insert((1, Rights::ALL, FOREVER)).unwrap();
        let entry = table.take(handle).unwrap();
        assert!(table.place(handle, entry));
        assert_eq!(table.entry(handle), Some(entry));
        assert!(!table.place(1 << 31, entry));
    }

    #[test]
    fn a_generation_comes_round_after_every_other_one() {
        let mut table = Table::new(1);
        let first = table.insert(((), Rights::ALL, FOREVER)).unwrap();
        assert_eq!(table.close(first), Ok(()));
        let others = if cfg!(miri) { 16 } else { u16::MAX };
        table.slots[0].generation = u16::MAX - others + 1;
        for _ in 0..others {
            let handle = table.insert(((), Rights::ALL, FOREVER)).unwrap();
            assert!(handle != first && handle < 1 << 31);
            assert_eq!(table.close(handle), Ok(()));
        }
        assert_eq!(table.insert(((), Rights::ALL, FOREVER)), Some(first));
    }

    #[test]
    fn a_quota_past_max_handles_gives_max_handles() {
        for quota in [MAX_HANDLES + 1, 10 * MAX_HANDLES, usize::MAX] {
            assert_eq!(Table::<()>::new(quota).limit(), 32_768);
        }
        assert_eq!(Table::<()>::new(32_767).limit(), 32_767);
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "held must count the occupied slots")]
    fn a_count_that_drifts_from_the_slots_is_caught() {
        let mut table = Table::new(4);
        table.held = 1;
        table.insert(((), Rights::ALL, FOREVER));
    }
}
