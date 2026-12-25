//! The blocked DMA of each device, read from a fault log that the devices
//! behind one unit share.
//!
//! Attack: pending COB-6, mutants over the crate, every survivor killed

/// A blocked DMA or interrupt: the requester ID of the device and the
/// address it used, [`crate::INTERRUPT_REQUESTS`] for an interrupt.
pub type Fault = (u16, u64);

/// The most entries one [`Faults::take`] reads from the log, and the most
/// faults of other devices it keeps.
pub const KEPT: usize = 16;

/// Faults read for one device that belong to another, kept until that
/// device asks. When full, the oldest is dropped.
#[derive(Debug, Default)]
pub struct Faults {
    /// Oldest first, the free slots last.
    kept: [Option<Fault>; KEPT],
}

impl Faults {
    #[must_use]
    pub const fn new() -> Self {
        Self { kept: [None; KEPT] }
    }

    /// The address of the next blocked DMA of `source`: one kept earlier,
    /// or else the first of `source` among at most [`KEPT`] entries that
    /// `read` takes from the log, keeping those of other devices.
    pub fn take(&mut self, source: u16, mut read: impl FnMut() -> Option<Fault>) -> Option<u64> {
        if let Some(address) = self.take_kept(source) {
            return Some(address);
        }
        for _ in 0..KEPT {
            let (from, address) = read()?;
            if from == source {
                return Some(address);
            }
            self.keep((from, address));
        }
        None
    }

    fn take_kept(&mut self, source: u16) -> Option<u64> {
        let at = self
            .kept
            .iter()
            .position(|fault| matches!(fault, Some((from, _)) if *from == source))?;
        let rest = self.kept.get_mut(at..)?;
        let (_, address) = rest.first_mut()?.take()?;
        rest.rotate_left(1);
        Some(address)
    }

    fn keep(&mut self, fault: Fault) {
        if let Some(free) = self.kept.iter_mut().find(|slot| slot.is_none()) {
            *free = Some(fault);
        } else {
            self.kept.rotate_left(1);
            if let Some(newest) = self.kept.last_mut() {
                *newest = Some(fault);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Fault, Faults, KEPT};

    fn log(entries: &[Fault]) -> impl FnMut() -> Option<Fault> + '_ {
        let mut entries = entries.iter().copied();
        move || entries.next()
    }

    #[test]
    fn a_device_gets_its_own_fault() {
        let mut faults = Faults::new();
        assert_eq!(faults.take(1, log(&[(1, 0x8000)])), Some(0x8000));
        assert_eq!(faults.take(1, log(&[])), None);
    }

    #[test]
    fn another_devices_fault_read_on_the_way_is_kept_for_it() {
        let mut faults = Faults::new();
        assert_eq!(
            faults.take(1, log(&[(2, 0x2000), (1, 0x1000)])),
            Some(0x1000)
        );
        assert_eq!(faults.take(2, log(&[])), Some(0x2000));
        assert_eq!(faults.take(2, log(&[])), None);
    }

    #[test]
    fn kept_faults_come_back_oldest_first() {
        let mut faults = Faults::new();
        assert_eq!(faults.take(1, log(&[(2, 0x2000), (2, 0x3000)])), None);
        assert_eq!(faults.take(2, log(&[])), Some(0x2000));
        assert_eq!(faults.take(2, log(&[])), Some(0x3000));
    }

    #[test]
    fn a_taken_fault_frees_its_slot_without_dropping_others() {
        let mut faults = Faults::new();
        let mut reads: u64 = 0;
        let others = || {
            reads += 1;
            Some((if reads == 2 { 2 } else { 3 }, reads))
        };
        assert_eq!(faults.take(1, others), None);
        assert_eq!(faults.take(2, log(&[])), Some(2));
        assert_eq!(faults.take(1, log(&[(4, 0x99)])), None);
        assert_eq!(faults.take(3, log(&[])), Some(1));
        assert_eq!(faults.take(4, log(&[])), Some(0x99));
    }

    #[test]
    fn one_take_reads_at_most_kept_entries_and_drops_the_oldest_when_full() {
        let mut faults = Faults::new();
        let mut reads = 0;
        let other = || {
            reads += 1;
            Some((2, reads))
        };
        assert_eq!(faults.take(1, other), None);
        assert_eq!(reads, KEPT as u64);
        assert_eq!(faults.take(1, log(&[(2, 0x99)])), None);
        assert_eq!(faults.take(2, log(&[])), Some(2));
    }
}
