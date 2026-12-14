//! How each guarantee was checked on this boot: by an attack the base
//! stopped (`attack`), by a computation over real data (`computed`), only by
//! reading what the kernel set (`read`), or not at all (`untested`), each
//! with what it covers, so that a report never claims more than it showed.
//!
//! Attack: none, formats values the system measured itself into the test-mode
//! report

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

/// The keys of the proofs section.
pub const PROOF_KEYS: [&str; 5] = ["memory", "dma", "boot-log", "interrupts", "cpu"];

/// The kernel's lines for the checks that attack memory isolation.
const MEMORY_CHECKS: [&str; 2] = ["adkos: check page-tables ok", "adkos: check user-mode ok"];

/// How each guarantee was checked, from the boot `log` and the TPM section's
/// `tpm` fields.
#[must_use]
pub fn proofs(log: &str, tpm: &[(&str, String)]) -> Vec<(&'static str, String)> {
    Vec::from([
        ("memory", memory(log)),
        ("dma", dma(log)),
        ("boot-log", boot_log(tpm)),
        (
            "interrupts",
            String::from("read: remapping as the kernel set it, no forged interrupt sent"),
        ),
        (
            "cpu",
            String::from("read: protections as the kernel set them, leaks not tested"),
        ),
    ])
}

/// Whether the kernel's `user-mode` check stopped the `fault` programs that
/// read the kernel, run a privileged instruction and write their own code,
/// and its `page-tables` check found the tables kept and freed as expected.
fn memory(log: &str) -> String {
    let passed = MEMORY_CHECKS
        .iter()
        .all(|check| log.lines().any(|line| line.starts_with(check)));
    if passed {
        String::from(
            "attack: programs stopped reading the kernel, running privileged code, writing code",
        )
    } else {
        String::from("untested: a memory check failed or is missing")
    }
}

/// How many USB controllers saw the IOMMU block the DMA they were told to
/// make outside their memory; no other driver tries one yet.
fn dma(log: &str) -> String {
    let usb = crate::usb(log);
    let controllers = usb.iter().filter(|(key, _)| !key.contains('/'));
    let tried = controllers.clone().count();
    let blocked = controllers
        .filter(|(_, said)| said.split(' ').any(|word| word == "blocked-dma=yes"))
        .count();
    if blocked > 0 {
        format!("attack: blocked on {blocked} of {tried} USB controllers, other drivers untested")
    } else {
        String::from("untested: no driver showed the IOMMU blocking its DMA")
    }
}

/// Whether the TPM event log replayed to the PCRs the TPM holds.
fn boot_log(tpm: &[(&str, String)]) -> String {
    let field = |name| {
        tpm.iter()
            .find(|(key, _)| *key == name)
            .map(|(_, value)| value)
    };
    match (field("replay"), field("event-log")) {
        (Some(replay), _) if replay == "matches" => {
            String::from("computed: the event log replays to the TPM's PCRs")
        }
        (Some(replay), _) => format!("untested: replay={replay}"),
        (None, Some(log)) => format!("untested: event-log={log}"),
        (None, None) => String::from("untested: no TPM answered"),
    }
}
