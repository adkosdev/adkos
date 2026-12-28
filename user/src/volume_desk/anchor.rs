//! The anchor of the open volume in the TPM: the boot counter moves on during
//! the boot too, so that a copy of the disk taken before no longer matches it.
//!
//! Attack: `mutants user/src/volume_desk/anchor.rs`

use super::{Failure, Machine, Storage, VolumeDesk};
use crate::FOREVER;
use crate::chip::Chip;

const MINUTE: u64 = 60_000;
/// Milliseconds between two looks at whether anything was written.
const CHECK_EVERY: u64 = 10 * MINUTE;
/// Milliseconds after which one more anchor may be made. Each writes the NV
/// memory of the TPM, which wears: 12 a day are some 44,000 in ten years.
const EARNED_EVERY: u64 = 120 * MINUTE;
/// The anchors that may be made one after another.
pub(super) const MOST_SAVED: u64 = 4;
/// Those of them that only a change to who opens an account may use.
const KEPT_FOR_ACCOUNTS: u64 = 2;

/// When the volume is anchored next, and how many anchors may be made by then.
#[derive(Debug)]
pub(super) struct Anchor {
    check_at: u64,
    saved: u64,
    /// Since when the next anchor is being earned.
    earned_at: u64,
    /// Whether who opens an account changed since the last anchor.
    accounts_changed: bool,
    /// Whether the volume may record an epoch the counter was not seen to reach.
    unfinished: bool,
    /// Whether the last anchor failed, which is said once.
    failing: bool,
}

impl Anchor {
    /// The anchor of a volume that opened at `now`, in step with the counter.
    pub(super) const fn new(now: u64) -> Self {
        Self {
            check_at: now.saturating_add(CHECK_EVERY),
            saved: MOST_SAVED,
            earned_at: now,
            accounts_changed: false,
            unfinished: false,
            failing: false,
        }
    }

    /// Whether an anchor may be made at `now`, which is when to check.
    fn may_anchor(&mut self, now: u64) -> bool {
        let earned = now.saturating_sub(self.earned_at) / EARNED_EVERY;
        self.saved = self.saved.saturating_add(earned).min(MOST_SAVED);
        self.earned_at = if self.saved == MOST_SAVED {
            now
        } else {
            self.earned_at
                .saturating_add(earned.saturating_mul(EARNED_EVERY))
        };
        let kept = if self.accounts_changed {
            0
        } else {
            KEPT_FOR_ACCOUNTS
        };
        self.saved > kept
    }
}

impl<F: Storage, S: Machine, T: Chip> VolumeDesk<F, S, T> {
    /// Starts to anchor the volume that opened at `epoch`, 0 when the boot
    /// counter was not checked: one out of step with it must not come to match
    /// it.
    pub(super) fn start_anchoring(&mut self, epoch: u64) {
        let now = self.desk.system.clock();
        self.anchor = (epoch != 0).then(|| Anchor::new(now));
    }

    /// When [`Self::anchor_if_due`] has something to do, unless a request
    /// changes it.
    pub(super) fn next_anchor_check(&self) -> u64 {
        self.anchor
            .as_ref()
            .map_or(FOREVER, |anchor| anchor.check_at)
    }

    /// Has the volume anchored as soon as it may be: who opens an account
    /// changed, which a copy of the disk from before would undo.
    pub(super) fn anchor_soon(&mut self) {
        if let Some(anchor) = &mut self.anchor {
            anchor.accounts_changed = true;
            anchor.check_at = 0;
        }
    }

    /// Anchors the volume when it is time to check, something was written
    /// since the last anchor and the TPM is not written too often for it.
    pub(super) fn anchor_if_due(&mut self) {
        let now = self.desk.system.clock();
        let Some(anchor) = &mut self.anchor else {
            return;
        };
        if now < anchor.check_at {
            return;
        }
        anchor.check_at = now.saturating_add(CHECK_EVERY);
        if !anchor.may_anchor(now) {
            return;
        }
        let done = match self.desk.files.is_written() {
            Ok(false) if !anchor.unfinished => {
                anchor.accounts_changed = false;
                return;
            }
            Ok(_) => self.anchor(),
            Err(failure) => Err(failure),
        };
        let Some(anchor) = &mut self.anchor else {
            return;
        };
        let was_failing = core::mem::replace(&mut anchor.failing, done.is_err());
        match done {
            Ok(Some(epoch)) => {
                anchor.accounts_changed = false;
                self.desk
                    .system
                    .say(format_args!("users anchored the disk epoch={epoch}"));
            }
            Ok(None) => anchor.check_at = 0,
            Err(failure) if !was_failing => self.desk.system.say(format_args!(
                "users cannot anchor the disk reason={failure}"
            )),
            Err(_) => {}
        }
    }

    /// Records in the volume the value the boot counter takes next and then
    /// moves the counter on, so a power loss in between leaves the volume one
    /// ahead, which opens. The counter is read again each time, as an attempt
    /// that failed may have moved it. Answers nothing when it finished an
    /// attempt that failed and the volume changed after that one recorded its
    /// value: a copy from in between matches the counter until the next.
    fn anchor(&mut self) -> Result<Option<u64>, Failure> {
        let (Some(tpm), Some(pinned), Some(anchor)) =
            (&mut self.tpm, &self.pinned, &mut self.anchor)
        else {
            return Err("gone");
        };
        let next = tpm.epoch(pinned)?.checked_add(1).ok_or("counter spent")?;
        let was_unfinished = core::mem::replace(&mut anchor.unfinished, true);
        self.desk.files.record_epoch(next)?;
        anchor.saved = anchor.saved.saturating_sub(1);
        if tpm.advance(pinned)? != next {
            return Err("counter moved");
        }
        anchor.unfinished = false;
        let is_behind = was_unfinished && self.desk.files.is_written()?;
        Ok((!is_behind).then_some(next))
    }
}
