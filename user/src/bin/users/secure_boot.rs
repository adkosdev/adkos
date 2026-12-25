//! What this boot gives the check, the certificate and the enrolment of the
//! machine's own Secure Boot key.
//!
//! Attack: none, passes on the boot's records and the TPM, with no logic

#![forbid(unsafe_code)]

use alloc::vec::Vec;

use adkos_secure_boot::measured;
use adkos_tpm::{Hash, MODULUS};
use adkos_user::block;
use adkos_user::own_key::{self, Boot, Measured, OwnKey};

use super::tpm::{Tpm, WriterKey};
use super::{EVENT_LOG, Failure, Service, read_whole, report, say, sys_field};

/// The loader the release signature covers, granted with the TPM.
const LOADER: u64 = 6;
/// The staging partition, served by `files` as a disk of its own; granted
/// with the TPM.
const STAGING: u64 = 7;

/// This boot, with the client of the staging partition.
struct ThisBoot(block::Client);

impl ThisBoot {
    fn new() -> Self {
        Self(block::Client::inline(STAGING))
    }
}

impl Boot for ThisBoot {
    fn secure_boot(&self) -> Option<u64> {
        sys_field("sys/secureboot", "enabled")
    }

    fn time(&self) -> Option<u64> {
        sys_field("sys/time", "boot")
    }

    fn loader(&self) -> Result<Vec<u8>, Failure> {
        read_whole(LOADER, adkos_bootinfo::MAX_LOADER)
    }

    fn event_log(&self) -> Result<Vec<u8>, Failure> {
        read_whole(EVENT_LOG, adkos_bootinfo::MAX_EVENT_LOG)
    }

    fn sectors(&self) -> Option<u64> {
        self.0.sectors()
    }

    fn read(&self, sector: u64, data: &mut [u8]) -> bool {
        self.0.read_run(sector, data)
    }

    fn write(&self, sector: u64, data: &[u8]) -> bool {
        self.0.write_run(sector, data)
    }

    fn flush(&self) -> bool {
        self.0.flush()
    }

    fn report(&self, text: &str) {
        report(text);
    }

    fn say(&self, line: core::fmt::Arguments<'_>) {
        say(line);
    }
}

impl Measured for Tpm {
    fn loader_pcr(&mut self, hash: Hash) -> Result<Vec<u8>, Failure> {
        self.pcrs(hash).map(|[loader, ..]| loader)
    }

    fn enrolled_key(
        &mut self,
        staged: &measured::StagedKeys<'_>,
    ) -> Result<[u8; MODULUS], Failure> {
        Self::enrolled_key(self, staged)
    }
}

/// The Secure Boot key `writer` in the TPM, used with its auth value.
struct Held<'a> {
    tpm: &'a mut Tpm,
    writer: WriterKey,
    auth: &'a [u8],
}

impl OwnKey for Held<'_> {
    fn modulus(&mut self) -> Result<[u8; MODULUS], Failure> {
        self.tpm.writer_modulus(&self.writer)
    }

    fn sign(&mut self, digest: &[u8; 32]) -> Result<[u8; MODULUS], Failure> {
        self.tpm.sign(&self.writer, self.auth, digest)
    }
}

impl Service {
    /// [`own_key::warn`], for the open volume.
    pub(super) fn warn_of_secure_boot(&mut self) {
        let writer = self.writer_key();
        own_key::warn(
            &ThisBoot::new(),
            self.tpm.as_mut(),
            writer
                .as_ref()
                .map(|key| &key.name[..])
                .map_err(|failure| *failure),
            self.staging_key.as_ref().map(|key| &key.expose()[..]),
        );
    }

    /// [`own_key::certify_and_stage`] with the key the volume header names. Its auth
    /// value is derived from the volume key, which a reseal keeps, so the
    /// key outlives the machine secret on an encrypted volume.
    pub(super) fn certify_and_stage(&mut self) {
        let writer = self.writer_key();
        let (Some(tpm), Some(auth)) = (&mut self.tpm, self.signing_auth.as_ref()) else {
            return;
        };
        let auth = &auth.expose()[..];
        own_key::certify_and_stage(
            self.machine.is_ok(),
            &ThisBoot::new(),
            &self.desk.files,
            writer.map(|writer| Held { tpm, writer, auth }),
            self.staging_key.as_ref().map(|key| &key.expose()[..]),
        );
    }

    /// [`own_key::under_staged_keys`]; no boot without a TPM is.
    pub(super) fn boot_under_staged_keys(
        &mut self,
        recorded: Option<&[u8]>,
        writer: &[u8],
        staging_key: Option<&[u8]>,
    ) -> bool {
        self.tpm.as_mut().is_some_and(|tpm| {
            own_key::under_staged_keys(&ThisBoot::new(), tpm, recorded, writer, staging_key)
        })
    }
}
