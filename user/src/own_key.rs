//! The machine's own Secure Boot key: tells the console when a boot does not
//! run under it, makes its certificate, and stages what the loader enrols
//! ([Secure Boot](../../docs/secure-boot.md)).
//!
//! Attack: `mutants user/src/own_key.rs`

use alloc::vec::Vec;

use adkos_secure_boot::{SecureBootKey, Time, enrol, measured, staging};
use adkos_tpm::{Hash, MODULUS};
use adkos_vault::account::Store;

use crate::{Text, block};

type Failure = &'static str;

/// Why a boot with Secure Boot on does not run under the machine's own key.
pub const OTHER_KEYS: Failure = "other keys";
/// A sector of the staging partition, in bytes.
const SECTOR_BYTES: u64 = block::SECTOR as u64;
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

/// What this boot was started with, the staging partition and the console.
pub trait Boot {
    /// Whether the kernel saw Secure Boot on: 1 or 0.
    fn secure_boot(&self) -> Option<u64>;
    /// When this boot started, as the digits of a date and time (see
    /// [`Time::of_enrolment`]).
    fn time(&self) -> Option<u64>;
    /// The loader the release signature covers.
    fn loader(&self) -> Result<Vec<u8>, Failure>;
    /// The loader's copy of the TPM event log.
    fn event_log(&self) -> Result<Vec<u8>, Failure>;
    /// The length of the staging partition.
    fn sectors(&self) -> Option<u64>;
    /// Reads whole sectors of the staging partition from `sector` on.
    fn read(&self, sector: u64, data: &mut [u8]) -> bool;
    /// Writes `data` to the staging partition from `sector` on, its last
    /// sector padded with zeros.
    fn write(&self, sector: u64, data: &[u8]) -> bool;
    /// Puts every write so far on stable storage.
    fn flush(&self) -> bool;
    /// Tells the console `text`, of any length.
    fn report(&self, text: &str);
    /// Tells the console a short `line`: a part past its end is left out.
    fn say(&self, line: core::fmt::Arguments<'_>);
}

/// The TPM's PCRs, which vouch for what this boot measured.
pub trait Measured {
    /// PCR 4 of the bank of `hash`: the loader the firmware ran.
    fn loader_pcr(&mut self, hash: Hash) -> Result<Vec<u8>, Failure>;
    /// The modulus of the key whose certificate PCR 7 shows as `PK`, with
    /// Secure Boot on under `staged` (see [`measured::enrolled_key`]);
    /// [`OTHER_KEYS`] only when it shows others.
    fn enrolled_key(&mut self, staged: &measured::StagedKeys<'_>)
    -> Result<[u8; MODULUS], Failure>;
}

/// The machine's Secure Boot key in the TPM, to use on this boot.
///
/// Only a boot the TPM released the machine secret to, the measured boot
/// the seal requires, uses it (see [`certify_and_stage`]).
pub trait OwnKey {
    /// The key's modulus, once this TPM holds or loads it.
    fn modulus(&mut self) -> Result<[u8; MODULUS], Failure>;
    fn sign(&mut self, digest: &[u8; 32]) -> Result<[u8; MODULUS], Failure>;
}

/// Tells the console when this boot does not run under the machine's own
/// key, the one named `writer`: with Secure Boot off, or on under other
/// keys, anyone with the machine in hand can start another loader and show a
/// password prompt like ours. When the key cannot be checked, it says why,
/// and under the machine's own key it says only that.
pub fn warn<M: Measured>(
    boot: &impl Boot,
    tpm: Option<&mut M>,
    writer: Result<&[u8], Failure>,
    staging_key: Option<&[u8]>,
) {
    let checked = match (tpm, boot.secure_boot()) {
        (None, _) => Err("no tpm"),
        (Some(tpm), Some(1)) => check_own_key(boot, tpm, writer, staging_key),
        _ => return boot.report(SECURE_BOOT_OFF_WARNING),
    };
    match checked {
        Ok(()) => boot.report("users secure boot on own key"),
        Err(OTHER_KEYS) => boot.report(OTHER_KEYS_WARNING),
        Err(failure) => boot.say(format_args!("secure boot unverified reason={failure}")),
    }
}

/// Checks that the event log, which the TPM's PCR 7 vouches for, shows the
/// key named `writer` as `PK`, under the keys the staging partition holds.
/// It needs no secret of the TPM, which keeps the machine secret once other
/// keys changed PCR 7.
fn check_own_key(
    boot: &impl Boot,
    tpm: &mut impl Measured,
    writer: Result<&[u8], Failure>,
    staging_key: Option<&[u8]>,
) -> Result<(), Failure> {
    let writer = writer?;
    let staging_key = staging_key.ok_or("no staging key")?;
    if runs_under(boot, tpm, writer, Some(staging_key))? {
        Ok(())
    } else {
        Err("key of an earlier tpm")
    }
}

/// Whether PCR 7 shows the key named `writer` as `PK`, under the keys the
/// staging partition holds, authentic under `staging_key` when it is given.
fn runs_under(
    boot: &impl Boot,
    tpm: &mut impl Measured,
    writer: &[u8],
    staging_key: Option<&[u8]>,
) -> Result<bool, Failure> {
    let (database, exchange_key) = staged_keys(boot, staging_key)?;
    let enrolled = tpm.enrolled_key(&measured::StagedKeys {
        database: &database,
        exchange_key: &exchange_key,
    })?;
    Ok(adkos_tpm::names_signing_key(writer, &enrolled))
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
pub fn under_staged_keys(
    boot: &impl Boot,
    tpm: &mut impl Measured,
    recorded: Option<&[u8]>,
    writer: &[u8],
    staging_key: Option<&[u8]>,
) -> bool {
    let Some((hash, loader)) = recorded.and_then(adkos_tpm::recorded_manager) else {
        return false;
    };
    boot.secure_boot() == Some(1)
        && tpm.loader_pcr(hash).is_ok_and(|pcr| pcr == loader)
        && runs_under(boot, tpm, writer, staging_key) == Ok(true)
}

/// Makes the certificate of the machine's own `key`, kept in `files`, when it
/// has none yet, tells the console a fingerprint of the key and stages what
/// enrols it while Secure Boot is off, authentic under `staging_key`.
///
/// Does nothing unless the TPM `released` the machine secret, on the
/// measured boot the seal requires: whoever opens the volume can derive the
/// key's auth value, so this gate is what keeps a boot opened with the
/// recovery code alone, which the seal did not match, from certifying with
/// the key or staging an enrolment.
pub fn certify_and_stage(
    released: bool,
    boot: &impl Boot,
    files: &impl Store,
    key: Result<impl OwnKey, Failure>,
    staging_key: Option<&[u8]>,
) {
    if !released {
        return;
    }
    let certified = key.and_then(|mut key| {
        let modulus = key.modulus()?;
        certify(files, &mut key, modulus)?;
        Ok((key, modulus))
    });
    let (mut key, modulus) = match certified {
        Ok(certified) => certified,
        Err(failure) => {
            return boot.say(format_args!(
                "users secure boot key unavailable reason={failure}"
            ));
        }
    };
    let fingerprint = fingerprint(&modulus);
    let fingerprint = core::str::from_utf8(fingerprint.as_bytes()).unwrap_or_default();
    boot.say(format_args!(
        "users secure boot key {fingerprint} certified"
    ));
    match stage_enrolment(boot, files, (&mut key, modulus), staging_key) {
        Ok(generation) => boot.say(format_args!(
            "users secure boot staged generation={generation}"
        )),
        Err(failure) => boot.say(format_args!(
            "users secure boot not staged reason={failure}"
        )),
    }
}

/// The generation of the staging header that enrols `key`. A header that
/// does already is kept until the day after its stamp. Then the writes are
/// staged again, stamped now, without waiting until they are needed:
/// clearing the firmware's keys changes PCR 7, and the TPM then signs
/// nothing more, while a `db` left in place may carry a recent stamp.
fn stage_enrolment(
    boot: &impl Boot,
    files: &impl Store,
    key: (&mut impl OwnKey, [u8; MODULUS]),
    staging_key: Option<&[u8]>,
) -> Result<u32, Failure> {
    if boot.secure_boot() != Some(0) {
        return Err("secure boot not off");
    }
    let staged = staging_key.and_then(|staging_key| staged_time(boot, staging_key).ok());
    let kept = staged.as_ref().map(|(_, time)| *time);
    let now = Time::of_enrolment(boot.time(), kept);
    let time = kept.filter(|kept| kept.same_day(now)).unwrap_or(now);
    let payloads = enrolment(boot, files, key, time)?;
    if let Some((header, _)) = staged.filter(|(header, _)| header.holds_all(&planned(&payloads))) {
        return Ok(header.generation);
    }
    write_staging(
        boot,
        &planned(&payloads),
        staging_key.ok_or("no staging key")?,
    )
}

/// The payloads that enrol `key`, stamped `time` and signed by the TPM,
/// once the loader is the one the firmware measured. The event log is
/// only the loader's copy, but the key signs only after the TPM released
/// the machine secret to this boot's PCR 4 (see [`certify_and_stage`]), so a log that
/// names another loader cannot get that one signed.
fn enrolment(
    boot: &impl Boot,
    files: &impl Store,
    (key, modulus): (&mut impl OwnKey, [u8; MODULUS]),
    time: Time,
) -> Result<Vec<(staging::Kind, Vec<u8>)>, Failure> {
    let (loader, log) = measured_loader(boot)?;
    let own = SecureBootKey::new(modulus);
    let certified = own
        .certificate_signature(&files.read(SIGNING_CERTIFICATE)?)
        .ok_or("no certificate")?;
    let sign = |digest: &[u8; 32]| key.sign(digest);
    enrol::payloads(&own, &certified, (&loader, &log), time, sign).map_err(
        |refusal| match refusal {
            enrol::Refusal::Sign(failure) => failure,
            enrol::Refusal::Unsignable => "loader unsignable",
        },
    )
}

/// Makes the self-signed certificate of `key`, unless the kept one is
/// already this key's: a seal with no release writer it can keep makes a new
/// key.
fn certify(
    files: &impl Store,
    key: &mut impl OwnKey,
    modulus: [u8; MODULUS],
) -> Result<(), Failure> {
    let own = SecureBootKey::new(modulus);
    let kept = files.read(SIGNING_CERTIFICATE).unwrap_or_default();
    if own.certificate_signature(&kept).is_some() {
        return Ok(());
    }
    let signature = key.sign(&own.certificate_digest())?;
    files.write(SIGNING_CERTIFICATE, &own.certificate(&signature))
}

/// The loader the release signature covers and the TPM event log, once
/// the loader's Authenticode hash is the application the firmware last
/// measured into PCR 4: the loader running now, so a copy signed for
/// Secure Boot keeps this boot's PCR 4.
fn measured_loader(boot: &impl Boot) -> Result<(Vec<u8>, Vec<u8>), Failure> {
    let log = boot.event_log()?;
    let loader = boot.loader()?;
    measured::check(&log, &loader)?;
    Ok((loader, log))
}

/// The length of the staging partition in bytes and the [`staging::SECTOR`]
/// at each header copy.
fn open_staging(boot: &impl Boot) -> Result<(u64, [[u8; staging::SECTOR]; 2]), Failure> {
    let sectors = boot.sectors().ok_or("no staging")?;
    let len = sectors
        .checked_mul(SECTOR_BYTES)
        .ok_or("staging too large")?;
    let mut copies = [[0; staging::SECTOR]; 2];
    for (copy, offset) in copies.iter_mut().zip(staging::COPY_OFFSETS) {
        if !boot.read(offset / SECTOR_BYTES, copy) {
            return Err("staging unreadable");
        }
    }
    Ok((len, copies))
}

/// Writes `payloads` to the staging partition as `staging::stage` plans
/// it, under `key`, payloads first and the header last, each followed by a
/// flush, and answers the generation that holds them. A forged copy is
/// passed over, so its generation cannot stop staging.
fn write_staging(
    boot: &impl Boot,
    payloads: &[(staging::Kind, &[u8])],
    key: &[u8],
) -> Result<u32, Failure> {
    let (len, [first, second]) = open_staging(boot)?;
    let newest = staging::newest_authentic([&first, &second], len, key);
    let staged = staging::stage(newest.as_ref(), len, payloads, key).ok_or("staging refused")?;
    for (entry, (_, payload)) in staged.entries.iter().zip(payloads) {
        if !boot.write(entry.offset / SECTOR_BYTES, payload) {
            return Err("staging unwritable");
        }
    }
    if !boot.flush() {
        return Err("staging unwritable");
    }
    if !(boot.write(staged.header_offset / SECTOR_BYTES, &staged.header) && boot.flush()) {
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
fn staged_time(boot: &impl Boot, key: &[u8]) -> Result<(staging::Header, Time), Failure> {
    let (len, [first, second]) = open_staging(boot)?;
    let header = staging::newest_authentic([&first, &second], len, key).ok_or("nothing staged")?;
    let entry = header
        .entry(staging::Kind::PlatformKey)
        .ok_or("staging incomplete")?;
    let time = enrol::written_time(&read_payload(boot, entry)?).ok_or("staging damaged")?;
    Ok((header, time))
}

/// The values of `db` and `KEK` that the newest staging header's writes
/// set, once each payload is the one its entry names and, given `key`, the
/// header is the one `users` staged under it.
fn staged_keys(boot: &impl Boot, key: Option<&[u8]>) -> Result<(Vec<u8>, Vec<u8>), Failure> {
    let (len, [first, second]) = open_staging(boot)?;
    let header = staging::newest([&first, &second], len).ok_or("nothing staged")?;
    if key.is_some_and(|key| !header.is_authentic(key)) {
        return Err("staging forged");
    }
    let value = |kind| {
        let entry = header.entry(kind).ok_or("staging incomplete")?;
        let write = read_payload(boot, entry)?;
        enrol::written_value(&write)
            .map(Vec::from)
            .ok_or("staging damaged")
    };
    Ok((
        value(staging::Kind::Database)?,
        value(staging::Kind::KeyExchangeKey)?,
    ))
}

/// The payload `entry` names, read from the staging partition. A payload
/// longer than the event log is refused unread: the firmware measures the
/// value it sets into the log, so such a one could never match.
fn read_payload(boot: &impl Boot, entry: &staging::Entry) -> Result<Vec<u8>, Failure> {
    let len = usize::try_from(entry.len).map_err(|_| "staging damaged")?;
    if len > adkos_bootinfo::MAX_EVENT_LOG {
        return Err("staging too large");
    }
    let mut bytes = alloc::vec![0; len.next_multiple_of(block::SECTOR)];
    if !boot.read(entry.offset / SECTOR_BYTES, &mut bytes) {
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

#[cfg(test)]
mod tests;
