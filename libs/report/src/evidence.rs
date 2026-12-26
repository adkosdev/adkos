//! How each guarantee was checked on this boot: by an attack the base
//! stopped (`attack`), by a computation over real data (`computed`), only by
//! reading what the kernel set (`read`), or not at all (`untested`), or that
//! the guarantee did not hold (`failed`), each with what it covers, so that a report never claims more than it showed.
//!
//! Attack: none, formats values the system measured itself into the test-mode
//! report

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::devices::is_address;
use crate::records::{self, Remapping, Switches};

/// The keys of the proofs section.
pub const PROOF_KEYS: &[&str] = &[
    "memory",
    "dma",
    "boot-log",
    "interrupts",
    "cpu",
    "restart",
    "crypto",
    "handles",
];

/// The `interrupts` proof when no interrupt was forged.
pub const NOT_FORGED: &str = "read: remapping as the kernel set it, no forged interrupt sent";

/// The kernel's lines for the checks that attack memory isolation.
const MEMORY_CHECKS: &[&str] = &["adkos: check page-tables ok", "adkos: check user-mode ok"];

/// How each guarantee was checked, from the boot `log`, the TPM section's
/// `tpm` fields, how the crash of a driver went (`restart`, see
/// [`crash()`](crate::crash())), how the cryptography did over test data
/// (`crypto`), how the kernel did against abused handles (`handles`) and how
/// a forged interrupt went (`interrupts`, see [`interrupts()`]).
#[must_use]
pub fn proofs(
    log: &str,
    tpm: &[(&str, String)],
    [restart, crypto, handles, interrupts]: [&str; 4],
) -> Vec<(&'static str, String)> {
    Vec::from([
        ("memory", memory(log)),
        ("dma", dma(log)),
        ("boot-log", boot_log(tpm)),
        ("interrupts", String::from(interrupts)),
        ("cpu", cpu(log)),
        ("restart", String::from(restart)),
        ("crypto", String::from(crypto)),
        ("handles", String::from(handles)),
    ])
}

/// Whether the protections against speculation were still there as the CPUs
/// switched between programs, from the kernel's [`Switches`] record. That
/// IBPB ran is counted; whether it leaves nothing to leak is not tested.
fn cpu(log: &str) -> String {
    let Some(seen) = records::last::<Switches>(log).filter(|seen| seen.count > 0) else {
        return String::from("read: protections as the kernel set them, leaks not tested");
    };
    let Switches { cpus, count, .. } = seen;
    if seen.registers == Some(false) {
        return String::from("failed: a CPU lost a protection the kernel had set");
    }
    let registers = match seen.registers {
        Some(_) => format!("registers kept on {cpus} CPUs"),
        None => String::from("no registers to set"),
    };
    match seen.cleared {
        Some(cleared) => {
            format!("read: {registers}, IBPB after {cleared} of {count} switches, leaks not tested")
        }
        None => format!("read: {registers}, CPU without IBPB, leaks not tested"),
    }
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

/// For each kind of driver that tries the proof, how many of those the
/// kernel started saw the IOMMU block the DMA they were told to make outside
/// their memory, as `xhci 1/2`; a kind tries when one of its drivers says
/// `iommu blocked-dma=`, and those none of which said `yes` are named apart.
fn dma(log: &str) -> String {
    let drivers = drivers(log);
    let mut kinds: Vec<&str> = Vec::new();
    for (kind, _) in &drivers {
        if !kinds.contains(kind) {
            kinds.push(kind);
        }
    }
    let mut shown = Vec::new();
    let mut unshown = Vec::new();
    for kind in kinds {
        let outcomes: Vec<Option<&str>> = drivers
            .iter()
            .filter(|(other, _)| *other == kind)
            .map(|(_, said)| blocked_dma(log, said))
            .collect();
        let blocked = outcomes.iter().filter(|seen| **seen == Some("yes")).count();
        if blocked > 0 {
            shown.push(format!("{kind} {blocked}/{}", outcomes.len()));
        } else if outcomes.iter().any(Option::is_some) {
            unshown.push(kind);
        }
    }
    match (shown.is_empty(), unshown.is_empty()) {
        (true, _) => String::from("untested: no driver showed the IOMMU blocking its DMA"),
        (false, true) => format!("attack: blocked for {}", shown.join(" ")),
        (false, false) => format!(
            "attack: blocked for {}, not shown for {}",
            shown.join(" "),
            unshown.join(" ")
        ),
    }
}

/// What the driver whose lines start with `said` saw of its stray DMA: the
/// value of `blocked-dma=` on its first `iommu` line.
pub(crate) fn blocked_dma<'a>(log: &'a str, said: &str) -> Option<&'a str> {
    log.lines()
        .filter_map(|line| line.strip_prefix(said)?.strip_prefix("iommu "))
        .find_map(|rest| {
            rest.split(' ')
                .find_map(|word| word.strip_prefix("blocked-dma="))
        })
}

/// Whether the kernel said in the boot `log` that every IOMMU unit remaps
/// interrupts, without which a forged one could reach a CPU.
#[must_use]
pub fn remaps_interrupts(log: &str) -> bool {
    records::first::<Remapping>(log).is_some_and(|record| record.on)
}

/// How the interrupt that `xhci` as `process` forged went, from `after`, the
/// log from then on; `None` until the driver says it.
#[must_use]
pub fn interrupts(after: &str, process: &str) -> Option<&'static str> {
    let said = format!("adkos: process {process} says xhci iommu blocked-interrupt=");
    let seen = after.lines().find_map(|line| line.strip_prefix(&said))?;
    Some(match seen {
        "yes" => "attack: an interrupt forged by the USB stick was blocked by the IOMMU",
        "untested" => NOT_FORGED,
        "elsewhere" => {
            "untested: the USB stick forged an interrupt, but another address was logged as blocked"
        }
        _ => "untested: the USB stick forged an interrupt, but no block of it was logged",
    })
}

/// Each device driver's kind and line prefix, `adkos: process <id> says
/// <kind> `.
fn drivers(log: &str) -> Vec<(&str, String)> {
    started(log)
        .filter_map(|(kind, process)| Some((kind, crate::said_by(process, kind)?)))
        .collect()
}

/// What the drivers the kernel started said after `topic`, in the order they
/// started.
pub(crate) fn said<'a>(log: &'a str, topic: &str) -> Vec<&'a str> {
    drivers(log)
        .iter()
        .flat_map(|(_, said)| log.lines().filter_map(move |line| line.strip_prefix(said)))
        .filter_map(|line| line.strip_prefix(topic))
        .collect()
}

/// Each device driver's kind and process id, from the kernel's
/// `adkos: driver <kind> for <address> process=<id>` lines.
pub(crate) fn started(log: &str) -> impl Iterator<Item = (&str, &str)> {
    log.lines().filter_map(|line| {
        let rest = line.strip_prefix("adkos: driver ")?;
        let (kind, rest) = rest.split_once(" for ")?;
        let (address, rest) = rest.split_once(' ')?;
        let process = rest
            .split(' ')
            .find_map(|word| word.strip_prefix("process="))?;
        let named = !kind.is_empty() && kind.bytes().all(|byte| byte.is_ascii_lowercase());
        (named && is_address(address)).then_some((kind, process))
    })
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
