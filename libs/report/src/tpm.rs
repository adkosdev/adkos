//! The TPM's section: the interface the kernel found it on, and what
//! `selftest` read from it with `adkos_tpm::probe`, which only reads, and
//! whether the TPM event log replays to its PCRs 0 to 7.
//!
//! Attack: none, formats values the system measured itself into the test-mode
//! report

use alloc::string::String;

/// The keys of the TPM section.
pub const TPM_KEYS: [&str; 17] = [
    "interface",
    "unreachable",
    "started",
    "vendor",
    "firmware",
    "lockout",
    "lockout-interval-s",
    "lockout-recovery-s",
    "banks",
    "event-log",
    "events",
    "replay",
    "pcr4",
    "pcr7",
    "ek-cert-rsa",
    "ek-cert-p256",
    "ek-cert-p384",
];

/// The interface of the TPM the kernel hands out (`fifo`, `crb`,
/// `crb-acpi` or `none`), from the last of the kernel's own `adkos: tpm`
/// lines, which says what it kept after checking the TPM's registers.
#[must_use]
pub fn tpm_interface(log: &str) -> Option<String> {
    let line = log
        .lines()
        .rev()
        .find_map(|line| line.strip_prefix("adkos: tpm interface="))?;
    line.split(' ').next().map(String::from)
}
