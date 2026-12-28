//! From the answer that opens the volume until `files` serves it: the boot
//! counter moves on, or the volume is out of step with it and waits for the
//! recovery code to go on as it is.
//!
//! Attack: `mutants user/src/volume_desk/settling.rs`

use alloc::string::String;

use adkos_crypto::Secret;
use adkos_vault::header::{Header, SECRET, Secret32};
use adkos_wire as wire;

use super::{Disk, Failure, Machine, NO_STORAGE, Storage, VolumeDesk, answers, release};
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

/// A volume out of step with the boot counter, with the request of `files`
/// that waits for the recovery code.
pub(super) struct OutOfStep {
    request: wire::Header,
    pending: Pending,
}

impl OutOfStep {
    /// Whether a server's secret waits to be shown.
    pub(super) const fn shows_secret(&self) -> bool {
        self.pending.secret.is_some()
    }
}

/// What `files` asks once it has the key.
enum Next {
    /// The boot counter moved; whether the disk kept its header before.
    Moved { kept: bool },
    /// To adopt the counter's value.
    Adopt(wire::Header),
}

impl<F: Storage, S: Machine, T: Chip> VolumeDesk<F, S, T> {
    /// Moves the boot counter on once `files` asks, and opens the disk once
    /// it serves the volume; answers the server's secret to show. A volume out
    /// of step waits for [`Self::adopt`].
    pub(super) fn settle(
        &mut self,
        mut pending: Pending,
    ) -> Result<Option<Secret<String>>, Failure> {
        let next = if pending.epoch == 0 {
            Ok(Next::Moved { kept: false })
        } else {
            self.next_step(pending.may_keep)
        };
        match next {
            Ok(Next::Moved { kept }) => match self.desk.files.serving() {
                Ok(()) => {
                    let secret = pending.secret.take();
                    self.serve_volume(pending, kept);
                    Ok(secret)
                }
                Err(failure) => self.fail(failure),
            },
            Ok(Next::Adopt(request)) if !pending.adopted => {
                self.disk = Disk::OutOfStep(OutOfStep { request, pending });
                Err(OUT_OF_STEP)
            }
            Ok(Next::Adopt(request)) => {
                answers::refuse(&self.desk.files, &request);
                self.fail(OUT_OF_STEP)
            }
            Err(failure) => self.fail(failure),
        }
    }

    /// Goes on with the volume `held` as it is, once `typed` is its recovery
    /// code: `files` records the boot counter's value in it.
    pub(super) fn adopt(
        &mut self,
        held: OutOfStep,
        typed: &str,
    ) -> Result<Option<Secret<String>>, Failure> {
        let opened = self.open_by_code(|code| held.pending.before.recover(code), typed);
        if let Err(failure) = opened {
            self.disk = Disk::OutOfStep(held);
            return Err(failure);
        }
        let OutOfStep {
            request,
            mut pending,
        } = held;
        pending.adopted = true;
        match answers::answer_adopt(&self.desk.files, &request) {
            Ok(()) => self.settle(pending),
            Err(failure) => self.fail(failure),
        }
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
        let sealed = sealing::kept(header.disk_slot().as_ref(), header.tpm_profile().as_ref());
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
    /// refused when it kept its header before and may not. One to adopt the
    /// counter's value is left to the caller.
    fn next_step(&mut self, may_keep: bool) -> Result<Next, Failure> {
        let mut buffer = [0; MAX_MESSAGE];
        let (header, body) = self.receive(&mut buffer)?;
        let request = volume::Request::decode(&header, body, &[], volume::SINCE);
        let (kept, epoch) = match request {
            Ok(volume::Request::Adopt(_)) => return Ok(Next::Adopt(header)),
            Ok(volume::Request::Advance(advance)) if advance.kept && !may_keep => {
                (true, Err("disk header not stored"))
            }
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
