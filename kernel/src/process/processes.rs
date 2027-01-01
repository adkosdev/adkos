//! The process table: a slot for each process id, so finding a process is
//! an index instead of a walk down a tree.
//!
//! Attack: `mutants kernel/src/process/*.rs`,
//! `kernel/src/process/fuzz.rs::random_system_calls_never_panic_or_leak`

use alloc::vec::Vec;

/// How many process ids the table holds: ids from 0 to one less.
pub const MAX_PROCESSES: u32 = 65_536;

/// Processes by id, each in the slot its id names. The table grows to the
/// largest id it held, and never past [`MAX_PROCESSES`].
#[derive(Debug)]
pub struct Processes<P> {
    slots: Vec<Option<P>>,
}

impl<P> Processes<P> {
    pub const fn new() -> Self {
        Self { slots: Vec::new() }
    }

    fn index(id: u32) -> Option<usize> {
        usize::try_from(id).ok().filter(|_| id < MAX_PROCESSES)
    }

    pub fn get(&self, id: u32) -> Option<&P> {
        self.slots.get(Self::index(id)?)?.as_ref()
    }

    pub fn get_mut(&mut self, id: u32) -> Option<&mut P> {
        self.slots.get_mut(Self::index(id)?)?.as_mut()
    }

    /// The processes of two different ids, both to change; `None` if
    /// either is missing or the ids are the same.
    pub fn pair_mut(&mut self, first: u32, second: u32) -> Option<(&mut P, &mut P)> {
        let indices = [Self::index(first)?, Self::index(second)?];
        let [first, second] = self.slots.get_disjoint_mut(indices).ok()?;
        Some((first.as_mut()?, second.as_mut()?))
    }

    pub fn contains_key(&self, id: u32) -> bool {
        self.get(id).is_some()
    }

    /// Puts `process` in the slot of `id` and gives back what was there;
    /// `Err` with `process` when `id` is past [`MAX_PROCESSES`] or the table
    /// cannot grow.
    pub fn insert(&mut self, id: u32, process: P) -> Result<Option<P>, P> {
        let Some(index) = Self::index(id) else {
            return Err(process);
        };
        if index >= self.slots.len() {
            let more = index.saturating_add(1).saturating_sub(self.slots.len());
            if self.slots.try_reserve_exact(more).is_err() {
                return Err(process);
            }
            self.slots.resize_with(index.saturating_add(1), || None);
        }
        let Some(slot) = self.slots.get_mut(index) else {
            return Err(process);
        };
        Ok(slot.replace(process))
    }

    pub fn remove(&mut self, id: u32) -> Option<P> {
        self.slots.get_mut(Self::index(id)?)?.take()
    }

    pub fn len(&self) -> usize {
        self.values().count()
    }

    /// The ids in use, from the lowest.
    #[cfg(test)]
    pub fn keys(&self) -> impl Iterator<Item = u32> + '_ {
        self.iter().map(|(id, _)| id)
    }

    /// Each process with its id, from the lowest id.
    pub fn iter(&self) -> impl Iterator<Item = (u32, &P)> {
        (0..MAX_PROCESSES)
            .zip(&self.slots)
            .filter_map(|(id, slot)| Some((id, slot.as_ref()?)))
    }

    /// Each process with its id, from the lowest id.
    pub fn iter_mut(&mut self) -> impl Iterator<Item = (u32, &mut P)> {
        (0..MAX_PROCESSES)
            .zip(&mut self.slots)
            .filter_map(|(id, slot)| Some((id, slot.as_mut()?)))
    }

    pub fn values(&self) -> impl Iterator<Item = &P> {
        self.slots.iter().flatten()
    }

    pub fn values_mut(&mut self) -> impl Iterator<Item = &mut P> {
        self.slots.iter_mut().flatten()
    }
}

#[cfg(test)]
impl<P> core::ops::Index<u32> for Processes<P> {
    type Output = P;

    fn index(&self, id: u32) -> &P {
        self.get(id).expect("no process with this id")
    }
}

impl<P> Default for Processes<P> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::{MAX_PROCESSES, Processes};
    use alloc::vec::Vec;

    #[test]
    fn each_process_sits_in_the_slot_of_its_id() {
        let mut table = Processes::new();
        assert_eq!(table.insert(5, 'a'), Ok(None));
        assert_eq!(table.insert(100, 'b'), Ok(None));
        assert_eq!(table.insert(5, 'c'), Ok(Some('a')));
        assert_eq!(
            (table.len(), table.get(5), table.get(6)),
            (2, Some(&'c'), None)
        );
        assert_eq!(table.keys().collect::<Vec<_>>(), [5, 100]);
        assert_eq!(table.remove(5), Some('c'));
        assert_eq!((table.remove(5), table.len()), (None, 1));
        assert!(table.contains_key(100) && !table.contains_key(99));
        if let Some(process) = table.get_mut(100) {
            *process = 'd';
        }
        assert_eq!(table.values().collect::<Vec<_>>(), [&'d']);
        assert_eq!(table.insert(7, 'e'), Ok(None));
        if let Some((first, second)) = table.pair_mut(100, 7) {
            core::mem::swap(first, second);
        }
        assert_eq!(table.iter().collect::<Vec<_>>(), [(7, &'d'), (100, &'e')]);
        assert!(table.pair_mut(7, 7).is_none() && table.pair_mut(7, 8).is_none());
    }

    #[test]
    fn ids_past_the_table_are_refused_without_growing_it() {
        let mut table = Processes::new();
        assert_eq!(table.insert(MAX_PROCESSES, 'a'), Err('a'));
        assert_eq!(table.insert(u32::MAX, 'a'), Err('a'));
        assert_eq!(table.get(u32::MAX), None);
        assert_eq!(table.remove(u32::MAX), None);
        assert_eq!(table.len(), 0);
        assert_eq!(table.insert(MAX_PROCESSES - 1, 'b'), Ok(None));
        assert_eq!(table.len(), 1);
    }

    /// Under Miri the table takes the first 16 ids only, as growing it to the
    /// last takes tens of seconds.
    #[test]
    fn a_full_table_refuses_ten_times_as_many_and_takes_a_freed_id() {
        let (fit, step) = if cfg!(miri) { (16, 4096) } else { (65_536, 1) };
        let mut table = Processes::new();
        let refused = (MAX_PROCESSES..MAX_PROCESSES * 10).step_by(step);
        let ids = (0..fit).chain(refused).chain([u32::MAX]);
        let taken = ids.filter(|&id| table.insert(id, ()).is_ok()).count();
        assert_eq!((taken, table.len()), (fit as usize, fit as usize));
        assert_eq!(table.remove(8), Some(()));
        assert_eq!(table.insert(MAX_PROCESSES, ()), Err(()));
        assert_eq!(table.insert(8, ()), Ok(None));
    }
}
