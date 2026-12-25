//! The machine's own Secure Boot key: tells the console when a boot does not
//! run under it, makes its certificate, and stages what the loader enrols
//! ([Secure Boot](../../../../docs/secure-boot.md)).
//!
//! Attack: pending AUD-2, account logic moved to a library with host tests

#![forbid(unsafe_code)]

use alloc::vec::Vec;

use adkos_secure_boot::{Time, enrol, measured, staging};
use adkos_tpm::MODULUS;
use adkos_user::{Text, block};

use super::tpm::{OTHER_KEYS, Tpm, WriterKey};
use super::{EVENT_LOG, Failure, Files, Service, read_whole, report, say, sys_field};

/// A sector of the staging partition, in bytes.
const SECTOR_BYTES: u64 = block::SECTOR as u64;
/// The loader the release signature covers, granted with the TPM.
const LOADER: u64 = 6;
/// The staging partition, served by `files` as a disk of its own; granted
/// with the TPM.
const STAGING: u64 = 7;
/// Shown on every boot with Secure Boot off.
const SECURE_BOOT_OFF_WARNING: &str = "secure boot off, not safe from another loader: \
in the firmware setup, clear the secure boot keys and turn secure boot on; adkos then enrols its own key";
/// Shown on every boot with Secure Boot on under keys other than the
/// machine's. It gives no advice: clearing the keys enrols the machine's own
/// only while the TPM, the loader and the staging are as they were.
const OTHER_KEYS_WARNING: &str =
    "secure boot on with keys other than adkos staged, not safe from another loader";
/// The Secure Boot key's self-signed certificate, in DER.
const SIGNING_CERTIFICATE: &str = "/users/.secure-boot-certificate";

impl Service {
    /// Tells the console when this boot does not run under the machine's own
    /// key: with Secure Boot off, or on under other keys, anyone with the
    /// machine in hand can start another loader and show a password prompt
    /// like ours. When the key cannot be checked, it says why, and under the
    /// machine's own key it says only that.
    pub(super) fn warn_of_secure_boot(&mut self) {
        let checked = match sys_field("sys/secureboot", "enabled") {
            _ if self.tpm.is_none() => Err("no tpm"),
            Some(1) => self.check_own_key(),
            _ => return report(SECURE_BOOT_OFF_WARNING),
        };
        match checked {
            Ok(()) => report("users secure boot on own key"),
            Err(OTHER_KEYS) => report(OTHER_KEYS_WARNING),
            Err(failure) => say(format_args!("secure boot unverified reason={failure}")),
        }
    }

    /// Checks that the event log, which the TPM's PCR 7 vouches for, shows
    /// the Secure Boot key the volume header names as `PK`, under the keys
    /// the staging partition holds. It needs no secret of the TPM, which
    /// keeps the machine secret once other keys changed PCR 7.
    fn check_own_key(&mut self) -> Result<(), Failure> {
        let writer = self.writer_key()?;
        let staging_key = self.staging_key.as_ref().ok_or("no staging key")?;
        let (database, exchange_key) = staged_keys(Some(staging_key.expose()))?;
        let staged = measured::StagedKeys {
            database: &database,
            exchange_key: &exchange_key,
        };
        let enrolled = self.tpm.as_mut().ok_or("no tpm")?.enrolled_key(&staged)?;
        if adkos_tpm::names_signing_key(&writer.name, &enrolled) {
            Ok(())
        } else {
            Err("key of an earlier tpm")
        }
    }

    /// Takes the Secure Boot key the volume header names, checks that this TPM
    /// holds or loads it, makes its certificate when it has none yet, and
    /// tells the console a fingerprint of the key. Its auth value is
    /// derived from the volume key, which a reseal keeps, so the key
    /// outlives the machine secret on an encrypted volume. Answers the key
    /// and its modulus once it is ready.
    ///
    /// The key is used only on a boot the TPM released the machine secret
    /// to, the measured boot the seal requires: whoever opens the volume
    /// can derive the auth value, so this gate is what keeps a boot opened
    /// with the recovery code alone, which the seal did not match, from
    /// certifying with the key or staging an enrolment.
    pub(super) fn prepare_signing_key(&mut self) -> Option<(WriterKey, [u8; MODULUS])> {
        let key = self.writer_key();
        let (Ok(_), Some(tpm), Some(auth)) =
            (&self.machine, &mut self.tpm, self.signing_auth.as_ref())
        else {
            return None;
        };
        let prepared = key.and_then(|key| {
            let modulus = tpm.writer_modulus(&key)?;
            certify(&self.desk.files, tpm, (&key, auth.expose()), modulus)?;
            Ok((key, modulus))
        });
        match &prepared {
            Ok((_, modulus)) => {
                let fingerprint = fingerprint(modulus);
                let fingerprint = core::str::from_utf8(fingerprint.as_bytes()).unwrap_or_default();
                say(format_args!(
                    "users secure boot key {fingerprint} certified"
                ));
            }
            Err(failure) => say(format_args!(
                "users secure boot key unavailable reason={failure}"
            )),
        }
        prepared.ok()
    }

    /// Stages what enrols the Secure Boot key whose blob and modulus are
    /// `key`, while Secure Boot is off, and tells the console how it went.
    pub(super) fn stage_enrolment(&mut self, key: &(WriterKey, [u8; MODULUS])) {
        match self.staged_enrolment(key) {
            Ok(generation) => say(format_args!(
                "users secure boot staged generation={generation}"
            )),
            Err(failure) => say(format_args!(
                "users secure boot not staged reason={failure}"
            )),
        }
    }

    /// The generation of the staging header that enrols `key`. A header that
    /// does already is kept until the day after its stamp. Then the writes are
    /// staged again, stamped now, without waiting until they are needed:
    /// clearing the firmware's keys changes PCR 7, and the TPM then signs
    /// nothing more, while a `db` left in place may carry a recent stamp.
    fn staged_enrolment(&mut self, key: &(WriterKey, [u8; MODULUS])) -> Result<u32, Failure> {
        if sys_field("sys/secureboot", "enabled") != Some(0) {
            return Err("secure boot not off");
        }
        let staged = self
            .staging_key
            .as_ref()
            .and_then(|staging_key| staged_time(staging_key.expose()).ok());
        let kept = staged.as_ref().map(|(_, time)| *time);
        let now = Time::of_enrolment(sys_field("sys/time", "boot"), kept);
        let time = kept.filter(|kept| kept.same_day(now)).unwrap_or(now);
        let payloads = self.enrolment(key, time)?;
        if let Some((header, _)) =
            staged.filter(|(header, _)| header.holds_all(&planned(&payloads)))
        {
            return Ok(header.generation);
        }
        let staging_key = self.staging_key.as_ref().ok_or("no staging key")?;
        write_staging(&planned(&payloads), staging_key.expose())
    }

    /// The payloads that enrol `key`, stamped `time` and signed by the TPM,
    /// once the loader is the one the firmware measured. The event
    /// log is only the loader's copy, but the key signs only after the TPM
    /// released the machine secret to this boot's PCR 4, so a log that
    /// names another loader cannot get that one signed. The gate on the
    /// released machine secret is that check: the key's auth value comes
    /// from the volume key, which the recovery code opens on any boot.
    fn enrolment(
        &mut self,
        (writer, modulus): &(WriterKey, [u8; MODULUS]),
        time: Time,
    ) -> Result<Vec<(staging::Kind, Vec<u8>)>, Failure> {
        let (Ok(_), Some(tpm), Some(auth)) =
            (&self.machine, &mut self.tpm, self.signing_auth.as_ref())
        else {
            return Err("no key");
        };
        let (loader, log) = measured_loader()?;
        let key = adkos_secure_boot::SecureBootKey::new(*modulus);
        let certificate = self.desk.files.read(SIGNING_CERTIFICATE)?;
        let certified = key
            .certificate_signature(&certificate)
            .ok_or("no certificate")?;
        let sign = |digest: &[u8; 32]| tpm.sign(writer, auth.expose(), digest);
        enrol::payloads(&key, &certified, (&loader, &log), time, sign).map_err(|refusal| {
            match refusal {
                enrol::Refusal::Sign(failure) => failure,
                enrol::Refusal::Unsignable => "loader unsignable",
            }
        })
    }

    /// Whether this boot runs under exactly the Secure Boot keys the
    /// machine staged to enrol its own key, the one named `writer`, as the
    /// first boot after enrolment does: the loader is the one in the boot
    /// `recorded` (PCR 4), the kernel saw Secure Boot on, and the event
    /// log, which the TPM's PCR 7 vouches for, shows Secure Boot on with
    /// that key's certificate as `PK` and `KEK`, and `db` and `KEK` as the
    /// staging partition holds them, authentic under `staging_key` when it
    /// is given. Clearing the keys and enrolling changed PCR 7, so the seal
    /// does not open; any other change of PCR 7, such as Secure Boot off or
    /// other keys, never seals again.
    pub(super) fn boot_under_staged_keys(
        &mut self,
        recorded: Option<&[u8]>,
        writer: &[u8],
        staging_key: Option<&[u8]>,
    ) -> bool {
        let recorded = recorded.and_then(adkos_tpm::recorded_manager);
        let (Some(tpm), Some((hash, loader))) = (self.tpm.as_mut(), recorded) else {
            return false;
        };
        let same_loader = sys_field("sys/secureboot", "enabled") == Some(1)
            && tpm.pcrs(hash).is_ok_and(|[manager, ..]| manager == loader);
        if !same_loader {
            return false;
        }
        let Ok((database, exchange_key)) = staged_keys(staging_key) else {
            return false;
        };
        let staged = measured::StagedKeys {
            database: &database,
            exchange_key: &exchange_key,
        };
        tpm.enrolled_key(&staged)
            .is_ok_and(|modulus| adkos_tpm::names_signing_key(writer, &modulus))
    }
}

/// Makes the self-signed certificate of the Secure Boot key `writer`, used
/// with `key_auth`, unless the kept one is already this key's: a seal with
/// no release writer it can keep makes a new key.
fn certify(
    files: &Files,
    tpm: &mut Tpm,
    (writer, key_auth): (&WriterKey, &[u8]),
    modulus: [u8; MODULUS],
) -> Result<(), Failure> {
    let key = adkos_secure_boot::SecureBootKey::new(modulus);
    let kept = files.read(SIGNING_CERTIFICATE).unwrap_or_default();
    if key.certificate_signature(&kept).is_some() {
        return Ok(());
    }
    let signature = tpm.sign(writer, key_auth, &key.certificate_digest())?;
    files.write(SIGNING_CERTIFICATE, &key.certificate(&signature))
}

/// The loader the release signature covers and the TPM event log, once
/// the loader's Authenticode hash is the application the firmware last
/// measured into PCR 4: the loader running now, so a copy signed for
/// Secure Boot keeps this boot's PCR 4.
fn measured_loader() -> Result<(Vec<u8>, Vec<u8>), Failure> {
    let log = read_whole(EVENT_LOG, adkos_bootinfo::MAX_EVENT_LOG)?;
    let loader = read_whole(LOADER, adkos_bootinfo::MAX_LOADER)?;
    measured::check(&log, &loader)?;
    Ok((loader, log))
}

/// The staging partition, its length in bytes and the [`staging::SECTOR`]
/// at each header copy.
fn open_staging() -> Result<(block::Client, u64, [[u8; staging::SECTOR]; 2]), Failure> {
    let disk = block::Client::inline(STAGING);
    let sectors = disk.sectors().ok_or("no staging")?;
    let len = sectors
        .checked_mul(SECTOR_BYTES)
        .ok_or("staging too large")?;
    let mut copies = [[0; staging::SECTOR]; 2];
    for (copy, offset) in copies.iter_mut().zip(staging::COPY_OFFSETS) {
        if !disk.transfer(false, offset / SECTOR_BYTES, copy) {
            return Err("staging unreadable");
        }
    }
    Ok((disk, len, copies))
}

/// Writes `payloads` to the staging partition as `staging::stage` plans
/// it, under `key`, payloads first and the header last, each followed by a
/// flush, and answers the generation that holds them. A forged copy is
/// passed over, so its generation cannot stop staging.
fn write_staging(payloads: &[(staging::Kind, &[u8])], key: &[u8]) -> Result<u32, Failure> {
    let (disk, len, [first, second]) = open_staging()?;
    let newest = staging::newest_authentic([&first, &second], len, key);
    let staged = staging::stage(newest.as_ref(), len, payloads, key).ok_or("staging refused")?;
    for (entry, (_, payload)) in staged.entries.iter().zip(payloads) {
        if !disk.write_run(entry.offset / SECTOR_BYTES, payload) {
            return Err("staging unwritable");
        }
    }
    if !disk.flush() {
        return Err("staging unwritable");
    }
    if !(disk.write_run(staged.header_offset / SECTOR_BYTES, &staged.header) && disk.flush()) {
        return Err("staging unwritable");
    }
    Ok(staged.generation)
}

/// `payloads` as [`staging`] takes them.
fn planned(payloads: &[(staging::Kind, Vec<u8>)]) -> Vec<(staging::Kind, &[u8])> {
    payloads
        .iter()
        .map(|(kind, bytes)| (*kind, bytes.as_slice()))
        .collect()
}

/// The newest staging header authentic under `key`, and the time stamp of the
/// `PK` write it names.
fn staged_time(key: &[u8]) -> Result<(staging::Header, Time), Failure> {
    let (disk, len, [first, second]) = open_staging()?;
    let header = staging::newest_authentic([&first, &second], len, key).ok_or("nothing staged")?;
    let entry = header
        .entry(staging::Kind::PlatformKey)
        .ok_or("staging incomplete")?;
    let time = enrol::written_time(&read_payload(&disk, entry)?).ok_or("staging damaged")?;
    Ok((header, time))
}

/// The values of `db` and `KEK` that the newest staging header's writes
/// set, once each payload is the one its entry names and, given `key`, the
/// header is the one `users` staged under it.
fn staged_keys(key: Option<&[u8]>) -> Result<(Vec<u8>, Vec<u8>), Failure> {
    let (disk, len, [first, second]) = open_staging()?;
    let header = staging::newest([&first, &second], len).ok_or("nothing staged")?;
    if key.is_some_and(|key| !header.is_authentic(key)) {
        return Err("staging forged");
    }
    let value = |kind| {
        let entry = header.entry(kind).ok_or("staging incomplete")?;
        let write = read_payload(&disk, entry)?;
        enrol::written_value(&write)
            .map(Vec::from)
            .ok_or("staging damaged")
    };
    Ok((
        value(staging::Kind::Database)?,
        value(staging::Kind::KeyExchangeKey)?,
    ))
}

/// The payload `entry` names, read from the staging `disk`. A payload
/// longer than the event log is refused unread: the firmware measures the
/// value it sets into the log, so such a one could never match.
fn read_payload(disk: &block::Client, entry: &staging::Entry) -> Result<Vec<u8>, Failure> {
    let len = usize::try_from(entry.len).map_err(|_| "staging damaged")?;
    if len > adkos_bootinfo::MAX_EVENT_LOG {
        return Err("staging too large");
    }
    let mut bytes = alloc::vec![0; len.next_multiple_of(block::SECTOR)];
    if !disk.read_run(entry.offset / SECTOR_BYTES, &mut bytes) {
        return Err("staging unreadable");
    }
    bytes.truncate(len);
    if entry.holds(&bytes) {
        Ok(bytes)
    } else {
        Err("staging damaged")
    }
}

/// The first eight bytes of the SHA-256 of `modulus`, in hex: enough for a
/// person to tell two keys apart.
fn fingerprint(modulus: &[u8; MODULUS]) -> Text<16> {
    let mut text = Text::new();
    for byte in adkos_crypto::sha256(modulus).iter().take(8) {
        text.add(format_args!("{byte:02x}"));
    }
    text
}
