//! Record 13 of the volume header, the highest release that opened the
//! volume ([the final volume](../../../docs/volume.md#sealing-to-the-tpm)),
//! kept with the seal that the TPM's release index guards: a release below
//! it gets no machine secret, so a raise of the index that a device on the
//! TPM's bus keeps failing no longer lets the release before an update open
//! accounts.
//!
//! Attack: `mutants user/src/volume_desk/release.rs`

use alloc::vec::Vec;

use adkos_tpm::Format;
use adkos_vault::Key;
use adkos_vault::header::release::{NOTHING_SEEN, Release, admits, before_raise, on_open};
use adkos_vault::header::{Header, Kind, Proved};

use super::secret::seal_slots;
use super::{Failure, Machine, RaisedHeader, Storage, VolumeDesk, sealing};
use crate::account_desk::System;
use crate::chip::{Chip, MachineSecret};

/// The loader enforced values below those the release index holds, which
/// it refuses unless a device on the TPM bus forged its unauthenticated
/// read of the index.
const BELOW_INDEX: Failure = "release below index";
/// A release below the highest one that opened the volume.
pub(super) const NEWER_SEEN: Failure = "newer release seen";

impl<F: Storage, S: Machine, T: Chip> VolumeDesk<F, S, T> {
    /// The header `proved` with the volume `key`, for `files` to store, with
    /// record 13 brought up to the release running and the index read (see
    /// [`on_open`]), and with every slot of the TPM sealed again: to open
    /// under either the values the TPM's release index holds or raised ones, when the loader enforced values
    /// above those in the index (an update raised them), with the
    /// values to raise the index to once the volume is mounted; or to the
    /// values the index holds alone, when a raise left a seal of both and
    /// the index is raised, so the previous release reads the header again.
    /// A power loss before the index is raised leaves a seal the next boot
    /// still opens (see [TPM hardening](../../../docs/tpm.md#rollback)).
    /// Answers the failure when a raise may be needed and could not be
    /// prepared, so the caller withholds the machine secret.
    pub(super) fn raised_header(
        &mut self,
        proved: &Proved<'_>,
        machine: &Result<MachineSecret, Failure>,
        key: &Key,
    ) -> Result<Option<RaisedHeader>, Failure> {
        let (Ok(machine), Some(pinned), Some(tpm)) = (machine, &self.pinned, &mut self.tpm) else {
            return Ok(None);
        };
        let header = proved.header();
        let sealed = sealing::kept(header.disk_slot().as_ref(), header.tpm_profile().as_ref());
        let writer = header.record(Kind::Writer, 0).ok_or("tampered")?;
        let format = adkos_tpm::unpin(&sealed).ok_or("tampered")?.format;
        let read = tpm
            .writer_release(&sealed, writer)
            .or_else(|_| tpm.writer_release(&sealed, writer))
            .and_then(|index| {
                Ok((
                    index,
                    self.desk
                        .system
                        .enforced_release()
                        .ok_or("release unknown")?,
                ))
            });
        let (index, loader) =
            read.inspect_err(|failure| report_kept(&self.desk.system, failure))?;
        if loader.0 < index.0 || loader.1 < index.1 {
            report_kept(&self.desk.system, BELOW_INDEX);
            return Err(BELOW_INDEX);
        }
        let values = (index.0.max(loader.0), index.1.max(loader.1));
        let raised = (values != index).then_some(values);
        let seen = header.release_seen().unwrap_or(NOTHING_SEEN);
        let next = on_open(&seen, release(index), release(loader));
        let resealing = raised.is_some() || format != Format::Release;
        if !resealing && next == seen {
            return Ok(None);
        }
        let requirement = adkos_tpm::Requirement {
            writer,
            values: index,
        };
        let resealed = if resealing {
            seal_slots(tpm, header, machine, (requirement, raised), pinned)
        } else {
            Ok(header.clone())
        };
        let resealed = resealed.and_then(|mut header| {
            header.set_record(Kind::ReleaseSeen, 0, next.encode());
            let stored = proved.replace(&header, key).ok_or("header too large")?;
            Ok((header, stored))
        });
        let (header, stored) = match resealed {
            Ok(resealed) => resealed,
            Err(failure) if raised.is_some() => {
                report_kept(&self.desk.system, failure);
                return Err(failure);
            }
            Err(failure) => {
                if resealing {
                    report_kept(&self.desk.system, failure);
                }
                return Ok(None);
            }
        };
        Ok(Some(RaisedHeader {
            header,
            stored,
            raise: raised,
        }))
    }

    /// Whether the release running is older than the highest one that opened
    /// the volume with `header`, or its values are unknown: it gets no machine
    /// secret. A return to the previous release with the same values opens as
    /// before.
    pub(super) fn older_than_seen(&self, header: &Header) -> bool {
        match (header.release_seen(), self.desk.system.enforced_release()) {
            (None, _) => false,
            (Some(seen), Some(running)) => !admits(&seen, release(running)),
            (Some(_), None) => true,
        }
    }

    /// Brings the first pair of record 13 up to the release running, in
    /// `header` and the copy `stored` for the disk, whether or not the TPM's
    /// release index could be read or the slots sealed again: a device on the
    /// bus that fails those, rather than the raise, still leaves the update
    /// recorded once `files` stores the header. A header with no room left
    /// keeps the record as it was.
    pub(super) fn record_running(
        &self,
        header: &mut Header,
        stored: &mut Option<(usize, Vec<u8>)>,
        proved: &Proved<'_>,
        key: &Key,
    ) {
        let Some(running) = self.desk.system.enforced_release() else {
            return;
        };
        let seen = header.release_seen().unwrap_or(NOTHING_SEEN);
        let next = before_raise(&seen, release(running));
        if next == seen {
            return;
        }
        let mut taken = header.clone();
        taken.set_record(Kind::ReleaseSeen, 0, next.encode());
        if let Some(replaced) = proved.replace(&taken, key) {
            *stored = Some(replaced);
            *header = taken;
        }
    }

    /// Tells the console whether the release index was raised to `values`.
    pub(super) fn report_raise(&self, raised: Result<(), Failure>, (keys, floor): (u64, u64)) {
        match raised {
            Ok(()) => self.desk.system.say(format_args!(
                "users release raised keys={keys} floor={floor}"
            )),
            Err(failure) => report_kept(&self.desk.system, failure),
        }
    }
}

/// The `machine` secret the disk was mounted with, withheld from a release
/// [older than the volume saw](VolumeDesk::older_than_seen); the seal is capped by then,
/// and the boot counter moved on, as for any open.
pub(super) fn unless_older(
    older: bool,
    machine: Result<MachineSecret, Failure>,
) -> Result<MachineSecret, Failure> {
    if older {
        return machine.and(Err(NEWER_SEEN));
    }
    machine
}

fn release((key_list, floor): (u64, u64)) -> Release {
    Release { key_list, floor }
}

/// Says on the console when record 13 of `header` holds a release above
/// the values the TPM's index was last proved to hold: an index that stays
/// behind is what a device on a TPM chip's bus leaves so that the release
/// before an update boots again. The proved values are those of the last
/// open that read the index, so a read that fails once right after a raise
/// warns too, which a bus that fails reads deserves.
pub(super) fn warn_of_failed_raises(system: &impl System, header: &Header) {
    let Some(seen) = header.release_seen() else {
        return;
    };
    let index = release((seen.index_key_list, seen.index_floor));
    if !admits(&seen, index) {
        system.say(format_args!(
            "users warning release index lags the release seen: check the TPM's bus"
        ));
    }
}

/// Tells the console that the release index stays at the values it holds,
/// and why.
fn report_kept(system: &impl System, failure: Failure) {
    system.say(format_args!("users release kept reason={failure}"));
}
