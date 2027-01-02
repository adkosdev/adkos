//! From the answer that opens the volume until `files` serves it: the boot
//! counter moves on, or the volume waits for the recovery code: one out of step
//! with the counter, to go on as it is, and one that cannot record it, to be
//! read only. One whose counter is not checked waits for nothing.
//!
//! Attack: `mutants user/src/volume_desk/settling.rs`

use alloc::string::String;
use alloc::vec::Vec;

use adkos_crypto::Secret;
use adkos_vault::header::{Header, SECRET, Secret32};
use adkos_wire as wire;

use super::{
    Asked, Disk, Failure, LEVEL, Machine, NO_STORAGE, NOT_RAISED, Storage, VolumeDesk, answers,
    release,
};
use crate::account_desk::ONLY_READ;
use crate::chip::{Chip, MachineSecret};
use crate::{MAX_MESSAGE, seal as sealing, volume};

/// The volume records another epoch than the boot counter's.
pub(super) const OUT_OF_STEP: Failure = "out of step";

/// A volume whose key `files` has and does not serve yet.
pub(super) struct Pending {
    /// The proved header `files` found, whose recovery slot proves the person.
    pub before: Header,
    /// The header once `files` stored what it was answered.
    pub header: Header,
    /// The boot counter's value, 0 when it is not checked.
    pub epoch: u64,
    /// The machine secret, or why accounts do without it.
    pub machine: Result<MachineSecret, Failure>,
    /// The auth value of the seal in `header`, when it was typed.
    pub auth: Option<Secret<[u8; SECRET]>>,
    /// The values to raise the release index to.
    pub raise: Option<(u64, u64)>,
    /// The TPM's lockout auth to set, and whether `header` is what brings it.
    pub lockout: Option<(Secret32, bool)>,
    /// Whether the volume saw a later release than this one.
    pub older: bool,
    /// Whether `files` may go on with the header it had.
    pub may_keep: bool,
    /// The server's secret a reseal made, to show once the disk is open.
    pub secret: Option<Secret<String>>,
    /// Whether the person already typed the recovery code for a volume out of
    /// step.
    pub adopted: bool,
}

/// A volume that waits for the recovery code, with the request of `files` for
/// what it is to be served as.
pub(super) struct Waiting {
    request: wire::Header,
    pending: Pending,
    awaits: Awaits,
}

/// What a volume waits for the recovery code to be.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Awaits {
    /// In step with the boot counter again.
    Step,
    /// Only read; whether the disk kept its header before.
    Reading { kept: bool },
}

impl Waiting {
    /// Whether the volume can only be read.
    pub(super) const fn is_only_read(&self) -> bool {
        matches!(self.awaits, Awaits::Reading { .. })
    }

    /// Whether a server's secret waits to be shown.
    pub(super) const fn shows_secret(&self) -> bool {
        self.pending.secret.is_some()
    }
}

/// What `files` asks once it has the key.
enum Next {
    /// The boot counter moved; whether the disk kept its header before.
    Moved { kept: bool },
    /// What only the person at the shell may agree to.
    Agree(wire::Header, Awaits),
    /// The key again, as it crashed.
    Key(Asked),
}

impl<F: Storage, S: Machine, T: Chip> VolumeDesk<F, S, T> {
    /// Moves the boot counter on once `files` asks, and opens the disk once
    /// it serves the volume; answers the server's secret to show. A volume out
    /// of step, or that can only be read, waits for [`Self::go_on`].
    pub(super) fn settle(
        &mut self,
        mut pending: Pending,
    ) -> Result<Option<Secret<String>>, Failure> {
        match self.next_step(&pending) {
            Ok(Next::Moved { kept }) => match self.desk.files.serving() {
                Ok(()) => {
                    let secret = pending.secret.take();
                    self.serve_volume(pending, kept);
                    Ok(secret)
                }
                Err(failure) => self.fail(failure),
            },
            Ok(Next::Agree(request, Awaits::Step)) if pending.adopted => {
                answers::refuse(&self.desk.files, &request);
                self.fail(OUT_OF_STEP)
            }
            Ok(Next::Agree(request, Awaits::Reading { kept })) if pending.epoch == 0 => {
                self.serve_to_read(&request, pending, kept)
            }
            Ok(Next::Agree(request, awaits)) => {
                let failure = match awaits {
                    Awaits::Step => OUT_OF_STEP,
                    Awaits::Reading { kept } => {
                        pending.secret = pending.secret.filter(|_| !kept);
                        ONLY_READ
                    }
                };
                self.disk = Disk::Waiting(Waiting {
                    request,
                    pending,
                    awaits,
                });
                Err(failure)
            }
            Ok(Next::Key(asked)) => Err(self.hold_again(asked)),
            Err(failure) => self.fail(failure),
        }
    }

    /// Goes on with the volume `held`, once `typed` is its recovery code: as it
    /// is, with the boot counter's value recorded in it, or to be read only.
    pub(super) fn go_on(
        &mut self,
        held: Waiting,
        typed: &str,
    ) -> Result<Option<Secret<String>>, Failure> {
        let opened = self.open_by_code(|code| held.pending.before.recover(code), typed);
        if let Err(failure) = opened {
            self.disk = Disk::Waiting(held);
            return Err(failure);
        }
        let Waiting {
            request,
            mut pending,
            awaits,
        } = held;
        if let Awaits::Reading { kept } = awaits {
            return self.serve_to_read(&request, pending, kept);
        }
        pending.adopted = true;
        match answers::answer_adopt(&self.desk.files, &request) {
            Ok(()) => self.settle(pending),
            Err(failure) => self.fail(failure),
        }
    }

    /// Answers the `request` of `files` to serve the volume to be read only, and
    /// opens the disk so. Accounts open in it to be read, but under a release
    /// whose raise it leaves for another boot. The TPM is capped as on any
    /// other, and drops the seals that a header the disk took replaced, unless
    /// the boot counter was not checked: the header may then be an older one, and
    /// the seals of the current disk the ones to drop.
    fn serve_to_read(
        &mut self,
        request: &wire::Header,
        pending: Pending,
        kept: bool,
    ) -> Result<Option<Secret<String>>, Failure> {
        let served = answers::answer_only_read(&self.desk.files, request)
            .and_then(|()| self.desk.files.serving());
        if let Err(failure) = served {
            return self.fail(failure);
        }
        let sealed = seal_of(&pending.header);
        let auth = pending.auth.as_ref().map_or(&[][..], |auth| auth.expose());
        let machine = pending
            .machine
            .and_then(|machine| self.cap(&sealed, auth).map(|()| machine));
        let machine = match pending.raise {
            Some(_) => machine.and(Err(NOT_RAISED)),
            None => release::unless_older(pending.older, machine),
        };
        self.desk.only_read();
        let is_checked = pending.epoch != 0;
        let header = if kept { pending.before } else { pending.header };
        self.finish(Disk::Open(header), machine);
        if is_checked && !kept && !pending.older {
            self.remove_replaced_revocation();
        }
        Ok(pending.secret)
    }

    /// Opens the disk, whose header is the one before when `files` `kept` it.
    fn serve_volume(&mut self, pending: Pending, kept: bool) {
        let Pending {
            before,
            mut header,
            machine,
            auth,
            mut raise,
            mut lockout,
            older,
            epoch,
            ..
        } = pending;
        if kept {
            header = before;
            self.release_lags |= raise.take().is_some();
            lockout = lockout.filter(|(_, written)| !written);
        }
        let sealed = seal_of(&header);
        let auth = auth.as_ref().map_or(&[][..], |auth| auth.expose());
        let machine = release::unless_older(older, self.mounted(&sealed, auth, machine));
        if machine.is_ok() {
            self.set_lockout(&sealed, lockout.map(|(auth, _)| auth));
        }
        self.raise = raise;
        self.finish(Disk::Open(header), machine);
        self.start_anchoring(epoch);
    }

    /// Answers the next request of `files`: to move the boot counter on,
    /// refused when it kept its header before and may not. One that needs the
    /// person is left to the caller.
    fn next_step(&mut self, pending: &Pending) -> Result<Next, Failure> {
        let mut buffer = [0; MAX_MESSAGE];
        let (header, body, again) = self.receive(&mut buffer)?;
        if let Some(asked) = again {
            return Ok(Next::Key(asked));
        }
        let request = volume::Request::decode(&header, body, &[], LEVEL);
        let (kept, epoch) = match request {
            Ok(volume::Request::Adopt(_)) => return Ok(Next::Agree(header, Awaits::Step)),
            Ok(volume::Request::OnlyRead(asked)) => {
                let kept = asked.kept;
                return Ok(Next::Agree(header, Awaits::Reading { kept }));
            }
            Ok(volume::Request::Advance(advance)) if advance.kept && !pending.may_keep => {
                (true, Err("disk header not stored"))
            }
            Ok(volume::Request::Advance(advance)) if pending.epoch == 0 => (advance.kept, Ok(0)),
            Ok(volume::Request::Advance(advance)) => {
                let epoch = match (&mut self.tpm, &self.pinned) {
                    (Some(tpm), Some(pinned)) => tpm.advance(pinned),
                    _ => Err("gone"),
                };
                (advance.kept, epoch)
            }
            _ => (false, Err(NO_STORAGE)),
        };
        answers::answer_advance(&self.desk.files, &header, epoch)?;
        Ok(Next::Moved { kept })
    }
}

/// The seal of the disk prompt's slot of `header`.
fn seal_of(header: &Header) -> Vec<u8> {
    sealing::kept(header.disk_slot().as_ref(), header.tpm_profile().as_ref())
}
