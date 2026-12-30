//! The machine secret sealed to the measured boot, the TPM's two indexes and
//! an auth value, and its release.
//!
//! Attack: `fuzz tpm_responses`, `mutants user/src/tpm_chip/sealing.rs`

use alloc::vec::Vec;

use adkos_crypto::Secret;
use adkos_tpm::revocation::{self, HANDLES};
use adkos_tpm::{Format, Hash};
use adkos_vault::account::{WAIT, WRONG};
use adkos_vault::header::SECRET;

use super::{Failure, SessionKind, TpmChip};
use crate::chip::{MachineSecret, Pinned, Sealable, SealedBlob};
use crate::tpm::{Device, PATIENCE};
use crate::volume_desk::Machine;

const RELEASED: &[u8] = b"adkos users released the machine secret";

impl<D: Device, S: Machine> TpmChip<D, S> {
    /// Releases a sealed blob with the profile it records, never one the TPM
    /// offers now, so a device answering for the TPM cannot move it to a
    /// weaker bank or key. A boot with options is refused before asking: the
    /// TPM would refuse it too, and the refusal must not read as a changed
    /// TPM, which the recovery code seals the disk to again.
    pub(super) fn release(&mut self, blob: &[u8], auth: &[u8]) -> Result<MachineSecret, Failure> {
        let sealed = adkos_tpm::unpin(blob)
            .filter(|sealed| sealed.format != Format::Key)
            .ok_or("corrupt seal")?;
        self.measured_mode(sealed.profile.hash)?;
        let primary = self.primary(sealed.profile)?;
        let secret = if sealed.pinned == primary.name {
            self.release_object(&primary, &sealed, auth)
        } else {
            Err("tpm key changed")
        };
        if secret.is_ok() {
            self.keep_attempts_limited();
        }
        self.device.flush(primary.handle);
        secret
    }

    /// Whether `blob` can be released on this boot, as far as can be told
    /// without its auth value: it parses, the boot has no options and the
    /// TPM's primary is the one it pins. One that names no revocation index
    /// is locked, as one whose index is gone.
    pub(super) fn ready(&mut self, blob: &[u8]) -> Result<(), Failure> {
        let sealed = adkos_tpm::unpin(blob)
            .filter(|sealed| sealed.format != Format::Key)
            .ok_or("corrupt seal")?;
        self.measured_mode(sealed.profile.hash)?;
        let primary = self.primary(sealed.profile)?;
        self.device.flush(primary.handle);
        if sealed.pinned != primary.name {
            return Err("tpm key changed");
        }
        match sealed.format {
            Format::Release(clear) | Format::Either(clear, _)
                if HANDLES.contains(&clear.handle) =>
            {
                Ok(())
            }
            _ => Err("locked"),
        }
    }

    fn release_object(
        &mut self,
        primary: &adkos_tpm::Primary,
        sealed: &adkos_tpm::Sealed,
        auth: &[u8],
    ) -> Result<MachineSecret, Failure> {
        let load = adkos_tpm::load(primary.handle, sealed.object).ok_or("corrupt seal")?;
        let item = self.handle(&load)?;
        let secret = self.unseal(primary, item, sealed, auth);
        self.device.flush(item);
        secret
    }

    /// Seals `secret` with the auth value `auth` to the measured `boot` and to
    /// what is `required` of the TPM's indexes: the loader the firmware ran
    /// (PCR 4), the Secure Boot state (PCR 7), the root key the loader
    /// measured (PCR 12), PCR 13 as the loader leaves it in the mode the boot
    /// measured, the release index (PCR 14 as the loader will measure it, and
    /// the index itself), PCR 15 at its reset value and the slot's bit of the
    /// revocation index, clear. It goes under the `proved` primary, in the
    /// bank [`Self::bank`] picks, and the console is told which. A boot that
    /// left PCR 4 or 12 unmeasured is refused, since another system could
    /// reach the same values, and so is a boot with options. The auth value is
    /// derived from the disk secret, so the TPM releases the object only to
    /// someone who typed that secret. While a raise moves the release index to
    /// `raised`, the seal opens under the values it holds or the raised ones
    /// (see [`adkos_tpm::ReleasePolicy`]).
    pub(super) fn seal(
        &mut self,
        (secret, auth): (&MachineSecret, &[u8]),
        boot: &Sealable,
        required: adkos_tpm::Requirement<'_>,
        raised: Option<(u64, u64)>,
        proved: &Pinned,
    ) -> Result<SealedBlob, Failure> {
        let hash = boot.hash;
        let (profile, primary) = (proved.profile, self.pinned_primary(proved)?);
        let options = adkos_tpm::options_pcr(hash, boot.mode.mark());
        let policy =
            adkos_tpm::ReleasePolicy::new(hash, &boot.measured, &options, required, raised)
                .ok_or("no such bit")?;
        let object = self.create(&primary, hash, PATIENCE, |parent| {
            adkos_tpm::create_sealed(parent, secret.expose(), auth, &policy.digest, hash)
        });
        if object.is_ok() {
            self.keep_attempts_limited();
        }
        self.device.flush(primary.handle);
        let object = object.map_err(|_| "seal")?;
        self.system.say(format_args!(
            "users sealed bank={} aes={}",
            hash.label(),
            profile.aes
        ));
        Ok(SealedBlob {
            blob: adkos_tpm::pin(profile, &object, &primary.name, policy.format()),
            branches: policy.branches(),
        })
    }

    /// The `bank`, or the one [`Self::bank`] picks, PCRs 4, 7 and 12 there and
    /// the mode the loader measured, when this boot may seal: PCR 15 is
    /// extended only when it `is_capped`, there are no boot options, and PCRs
    /// 4 and 12 were measured, since another system could reach unmeasured
    /// values.
    pub(super) fn sealable(
        &mut self,
        bank: Option<Hash>,
        is_capped: bool,
    ) -> Result<Sealable, Failure> {
        let (hash, [manager, secure, measured, options, _, cap]) = match bank {
            Some(hash) => (hash, self.pcrs(hash)?),
            None => self.bank()?,
        };
        if cap.iter().any(|&byte| byte != 0) != is_capped {
            return Err(if is_capped {
                "not capped"
            } else {
                "pcr 15 in use"
            });
        }
        let mode = self.installed_mode(hash, &options)?;
        if [&manager, &measured]
            .iter()
            .any(|value| value.iter().all(|&byte| byte == 0))
        {
            return Err("boot not measured");
        }
        Ok(Sealable {
            hash,
            measured: [manager, secure, measured],
            mode,
        })
    }

    /// Extends PCR 15 in every bank that holds it, then checks that `sealed`
    /// no longer opens.
    pub(super) fn cap(&mut self, sealed: &[u8], auth: &[u8]) -> Result<(), Failure> {
        let banks = self.banks()?;
        let answer = self.call(&adkos_tpm::extend(&banks, RELEASED))?;
        adkos_tpm::done(&answer).map_err(|_| "extend")?;
        match self.release(sealed, auth) {
            Err("locked") => Ok(()),
            Ok(_) => Err("not capped"),
            Err(failure) => Err(failure),
        }
    }

    /// Unseals `object` through a policy session salted to the primary key, so
    /// the secret crosses the bus encrypted with the session key, proving the
    /// object's auth value `auth` by an HMAC keyed with it, never sending it.
    fn unseal(
        &mut self,
        primary: &adkos_tpm::Primary,
        object: u32,
        sealed: &adkos_tpm::Sealed,
        auth: &[u8],
    ) -> Result<MachineSecret, Failure> {
        let hash = sealed.profile.hash;
        let fresh = &self.nonce(hash)?;
        let release = self.release_values()?;
        let session = self.start_session(primary, hash, SessionKind::Policy)?;
        let handle = session.handle;
        let session = adkos_tpm::with_auth(&session, auth);
        let answer = self
            .satisfy(handle, hash, sealed.format, release)
            .and_then(|()| self.call(&adkos_tpm::unseal(object, &sealed.name, &session, fresh)));
        let secret =
            answer.and_then(
                |answer| match adkos_tpm::unsealed(&answer, &session, fresh) {
                    Ok(secret) => machine_secret(&secret),
                    Err(adkos_tpm::MALFORMED) => Err("tampered"),
                    Err(code) if adkos_tpm::policy_failed(code) => Err("locked"),
                    Err(code) if adkos_tpm::wrong_auth(code) => Err(WRONG),
                    Err(adkos_tpm::LOCKOUT) => Err(WAIT),
                    Err(_) => Err("refused"),
                },
            );
        if secret.is_err() {
            self.device.flush(handle);
        }
        secret
    }

    /// Runs in the policy session `handle` the policy of a seal of `format`:
    /// its PCRs, the `release` values the index holds, its clear bit and its
    /// auth value, then for [`Format::Either`] `PolicyOR` over its branches,
    /// which holds for the branch of the values the index holds. A bit that
    /// is set, an index that is gone or a branch that does not hold answers
    /// `locked` before the auth value is checked, so it never counts towards
    /// the lockout.
    fn satisfy(
        &mut self,
        handle: u32,
        hash: Hash,
        format: Format<'_>,
        release: (u64, u64),
    ) -> Result<(), Failure> {
        self.policy_command(&adkos_tpm::policy_pcr(handle, hash))?;
        self.policy_command(&adkos_tpm::policy_release(handle, release))?;
        let (clear, branches) = match format {
            Format::Key => return Err("corrupt seal"),
            Format::Release(clear) => (clear, None),
            Format::Either(clear, branches) => (clear, Some(branches)),
        };
        let clear = revocation::policy_clear(handle, clear).ok_or("corrupt seal")?;
        adkos_tpm::done(&self.call(&clear)?).map_err(|code| {
            if revocation::is_revoked(code) {
                "locked"
            } else {
                "policy"
            }
        })?;
        self.policy_command(&adkos_tpm::policy_auth_value(handle))?;
        let Some(branches) = branches else {
            return Ok(());
        };
        let answer = self.call(&adkos_tpm::policy_or(handle, branches))?;
        adkos_tpm::done(&answer).map_err(|code| {
            if adkos_tpm::no_branch_held(code) {
                "locked"
            } else {
                "policy"
            }
        })
    }

    fn policy_command(&mut self, command: &[u8]) -> Result<(), Failure> {
        let answer = self.call(command)?;
        adkos_tpm::done(&answer).map_err(|_| "policy")
    }

    /// The values the release index holds, read as the loader reads them;
    /// without the index, or before it is first written, the seal is
    /// locked.
    pub(super) fn release_values(&mut self) -> Result<(u64, u64), Failure> {
        let answer = self.call(&adkos_tpm::read_release_plainly())?;
        adkos_tpm::plain_release(&answer).map_err(|code| {
            if adkos_tpm::index_missing(code) {
                "locked"
            } else {
                "refused"
            }
        })
    }
}

/// The machine secret in what the TPM unsealed.
fn machine_secret(unsealed: &Secret<Vec<u8>>) -> Result<MachineSecret, Failure> {
    if unsealed.expose().len() != SECRET {
        return Err("corrupt seal");
    }
    let mut machine = Secret::unfilled();
    machine.expose_mut().copy_from_slice(unsealed.expose());
    Ok(machine)
}
