//! The TPM's section: the interface the kernel found it on, and what
//! `selftest` read from it with `adkos_tpm::probe`, which only reads, and
//! whether the TPM event log replays to its PCRs 0 to 7.
//!
//! Attack: none, formats values the system measured itself into the test-mode
//! report

use alloc::string::String;

use crate::records::{self, Tpm};

/// The keys of the TPM section.
pub const TPM_KEYS: &[&str] = &[
    "interface",
    "place",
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
    "ek-chain",
    "ek-issuer",
];

/// Where the TPM is, by the `interface` the kernel found it on and the
/// `vendor` it names: a FIFO is a chip on a bus, a CRB started through ACPI is
/// inside the processor, and any other CRB may be either, though Intel makes
/// only TPMs inside its processors. Nothing on the machine tells whether the
/// bus of a chip is within reach, so it counts as open.
#[must_use]
pub fn tpm_place(interface: &str, vendor: Option<&str>) -> Option<&'static str> {
    match (interface, vendor) {
        ("fifo", _) => Some("chip"),
        ("crb-acpi", _) => Some("processor"),
        ("crb", Some("INTC")) => Some("processor, by its vendor"),
        ("crb", _) => Some("chip or processor"),
        _ => None,
    }
}

/// The interface of the TPM the kernel hands out (`fifo`, `crb`,
/// `crb-acpi` or `none`), from the last of the kernel's TPM records, which
/// says what it kept after checking the TPM's registers.
#[must_use]
pub fn tpm_interface(log: &str) -> Option<String> {
    let tpm = records::last::<Tpm>(log)?;
    Some(String::from(tpm.interface.name()))
}

/// Whether the kernel says in `log` that the firmware lists no TPM, rather than
/// one that it does not hand out.
#[must_use]
pub fn lists_no_tpm(log: &str) -> bool {
    let last = log
        .lines()
        .rfind(|line| line.starts_with("adkos: tpm interface="));
    last == Some("adkos: tpm interface=none table=no")
}
