//! How each guarantee was checked on this boot: by an attack the base
//! stopped (`attack`), by a computation over real data (`computed`), only by
//! reading what the kernel set (`read`), or not at all (`untested`), each
//! with what it covers, so that a report never claims more than it showed.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::devices::is_address;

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

/// For each kind of driver the kernel started, how many saw the IOMMU block
/// the DMA they were told to make outside their memory, as `xhci 1/2`, and
/// the kinds none of which showed it.
fn dma(log: &str) -> String {
    let mut kinds: Vec<(&str, usize, usize)> = Vec::new();
    for (kind, said) in drivers(log) {
        let blocked = usize::from(log.lines().any(|line| {
            line.strip_prefix(said.as_str())
                .and_then(|rest| rest.strip_prefix("iommu "))
                .is_some_and(|rest| rest.split(' ').any(|word| word == "blocked-dma=yes"))
        }));
        match kinds.iter_mut().find(|entry| entry.0 == kind) {
            Some(entry) => {
                entry.1 = entry.1.saturating_add(blocked);
                entry.2 = entry.2.saturating_add(1);
            }
            None => kinds.push((kind, blocked, 1)),
        }
    }
    let shown: Vec<String> = kinds
        .iter()
        .filter(|entry| entry.1 > 0)
        .map(|(kind, blocked, all)| format!("{kind} {blocked}/{all}"))
        .collect();
    if shown.is_empty() {
        return String::from("untested: no driver showed the IOMMU blocking its DMA");
    }
    let unshown: Vec<&str> = kinds
        .iter()
        .filter(|entry| entry.1 == 0)
        .map(|entry| entry.0)
        .collect();
    let shown = shown.join(" ");
    if unshown.is_empty() {
        format!("attack: blocked for {shown}")
    } else {
        format!(
            "attack: blocked for {shown}, not shown for {}",
            unshown.join(" ")
        )
    }
}

/// Each device driver's kind and line prefix, `adkos: process <id> says
/// <kind> `, from the kernel's `adkos: driver <kind> for <address>
/// process=<id>` lines.
fn drivers(log: &str) -> Vec<(&str, String)> {
    log.lines()
        .filter_map(|line| {
            let rest = line.strip_prefix("adkos: driver ")?;
            let (kind, rest) = rest.split_once(" for ")?;
            let (address, rest) = rest.split_once(' ')?;
            let process = rest
                .split(' ')
                .find_map(|word| word.strip_prefix("process="))?;
            let named = !kind.is_empty() && kind.bytes().all(|byte| byte.is_ascii_lowercase());
            (named && is_address(address)).then_some((kind, crate::said_by(process, kind)?))
        })
        .collect()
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
