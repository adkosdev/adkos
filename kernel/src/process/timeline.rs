//! Timelines: a counter that only goes up, which whoever finishes work
//! raises and whoever needs that work waits for.
//!
//! A timeline has two ends, as a channel does: one that signals and one that
//! waits. Whether anybody can still signal is so the count of the handles to
//! its signalling end, wherever they are, and never depends on their rights.
//!
//! Attack: `mutants kernel/src/process/*.rs`,
//! `kernel/src/process/fuzz.rs::random_system_calls_never_panic_or_leak`

use alloc::collections::BTreeSet;
use alloc::vec::Vec;
use core::ops::Bound;

use crate::lock::Locks;

use super::waits::Watcher;
use super::{Call, Error, Object, Rights, System, UserAccess, store, timeline_abi, wait_set};
use timeline_abi::{ADVANCE, FAIL, FAILED, MAX_VALUE};
use wait_set::{CLOSED, READABLE};

/// Sorts after every registration that waits for the same point.
const LAST: Watcher = (usize::MAX, u64::MAX);

#[derive(Debug, Default)]
pub(super) struct Timeline {
    value: u64,
    failed: bool,
    /// The handles to the end that waits and to the one that signals.
    references: [usize; 2],
    /// The registrations in wait sets that watch it, by the point each waits
    /// for, so that signalling costs by those it reaches.
    watchers: BTreeSet<(u64, Watcher)>,
}

impl Timeline {
    /// The signals that hold for whoever waits for `point`. One that was
    /// reached stays so when the timeline fails later.
    const fn signals(&self, point: u64) -> u64 {
        if point <= self.value {
            READABLE
        } else if self.failed {
            CLOSED
        } else {
            0
        }
    }

    /// The registrations that wait for a point after `value`, up to `last`.
    fn waiting(&self, last: u64) -> Vec<Watcher> {
        self.watchers
            .range((
                Bound::Excluded((self.value, LAST)),
                Bound::Included((last, LAST)),
            ))
            .map(|&(_, watcher)| watcher)
            .collect()
    }
}

impl<L: Locks> System<L> {
    /// Makes a timeline, and returns the handle that signals it and, in the
    /// high half, the one that waits for it.
    pub(super) fn new_timeline(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
    ) -> Result<u64, Error> {
        let id = store(&mut self.timelines, Timeline::default());
        let shared = Rights::DUPLICATE.with(Rights::TRANSFER);
        let ends = [true, false].map(|signals| Object::Timeline { id, signals });
        let rights = [Rights::WRITE, Rights::READ].map(|right| shared.with(right));
        self.grant_pair(call, ends, rights)
    }

    pub(super) fn signal_timeline(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
        value: u64,
        mode: u64,
    ) -> Result<u64, Error> {
        let id = self.check_timeline(call, handle, Rights::WRITE, "signal")?;
        let timeline = self.timeline(id).ok_or(Error::BadHandle)?;
        match mode {
            ADVANCE if value > MAX_VALUE => Err(Error::BadCall),
            FAIL if value != 0 => Err(Error::BadCall),
            ADVANCE | FAIL if timeline.failed => Err(Error::PeerClosed),
            ADVANCE if value <= timeline.value => Err(Error::BadCall),
            ADVANCE => {
                let reached = timeline.waiting(value);
                timeline.value = value;
                for watcher in reached {
                    self.mark(watcher, READABLE);
                }
                Ok(0)
            }
            FAIL => {
                self.fail(id);
                Ok(0)
            }
            _ => Err(Error::BadCall),
        }
    }

    pub(super) fn read_timeline(
        &mut self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
    ) -> Result<u64, Error> {
        let id = self.check_timeline(call, handle, Rights::READ, "read the timeline of")?;
        self.timeline_state(id).ok_or(Error::BadHandle)
    }

    /// The value of timeline `id`, with [`FAILED`] if it failed.
    pub(super) fn timeline_state(&mut self, id: usize) -> Option<u64> {
        let timeline = self.timeline(id)?;
        Some(timeline.value | if timeline.failed { FAILED } else { 0 })
    }

    /// The signals of timeline `id` for whoever waits for `point`.
    pub(super) fn timeline_signals(&self, id: usize, point: u64) -> u64 {
        self.timelines
            .get(id)
            .and_then(Option::as_ref)
            .map_or(CLOSED, |timeline| timeline.signals(point))
    }

    /// Runs `work` on the registrations that watch timeline `id`.
    pub(super) fn with_timeline_watchers<R>(
        &mut self,
        id: usize,
        work: impl FnOnce(&mut BTreeSet<(u64, Watcher)>) -> R,
    ) -> Option<R> {
        self.timeline(id)
            .map(|timeline| work(&mut timeline.watchers))
    }

    pub(super) fn retain_timeline(&mut self, id: usize, signals: bool) {
        if let Some(timeline) = self.timeline(id) {
            let [waiting, signalling] = &mut timeline.references;
            let references = if signals { signalling } else { waiting };
            *references = references.saturating_add(1);
        }
    }

    /// Takes off one handle to an end of timeline `id`. It fails with the
    /// last to the end that signals, and is freed with the last of all.
    pub(super) fn drop_timeline(&mut self, id: usize, signals: bool) {
        let Some(timeline) = self.timeline(id) else {
            return;
        };
        let [waiting, signalling] = &mut timeline.references;
        let references = if signals {
            &mut *signalling
        } else {
            &mut *waiting
        };
        *references = references.saturating_sub(1);
        let left = (*waiting, *signalling);
        if left.1 == 0 {
            self.fail(id);
        }
        if left == (0, 0)
            && let Some(slot) = self.timelines.get_mut(id)
        {
            *slot = None;
        }
    }

    /// Ends timeline `id` for good, and tells all that wait for a point it
    /// did not reach.
    fn fail(&mut self, id: usize) {
        let Some(timeline) = self.timeline(id).filter(|timeline| !timeline.failed) else {
            return;
        };
        timeline.failed = true;
        for watcher in timeline.waiting(MAX_VALUE) {
            self.mark(watcher, CLOSED);
        }
    }

    fn timeline(&mut self, id: usize) -> Option<&mut Timeline> {
        self.timelines.get_mut(id)?.as_mut()
    }

    fn check_timeline(
        &self,
        call: &mut Call<'_, impl UserAccess>,
        handle: u64,
        right: Rights,
        operation: &str,
    ) -> Result<usize, Error> {
        match self.check(call, handle, right, operation)? {
            (Object::Timeline { id, .. }, _) => Ok(id),
            _ => Err(Error::WrongObject),
        }
    }
}
