//! The TPM's section: the interface the kernel found it on, and what
//! `selftest` read from it with `adkos_tpm::probe`, which only reads.

use alloc::string::String;

/// The keys of the TPM section.
pub const TPM_KEYS: [&str; 8] = [
    "interface",
    "started",
    "vendor",
    "firmware",
    "lockout",
    "lockout-interval-s",
    "lockout-recovery-s",
    "banks",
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
