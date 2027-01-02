//! Finds a plainer machine that fails as a drawn one does: `--shrink` takes
//! one thing of the machine to something plainer at a time, boots what is
//! left and keeps it when a boot fails with the same error.

use std::iter;
use std::time::Duration;

use super::{
    CPU_MODELS, Draw, End, Interruption, LOW_MEMORY_MIB, MEMORY_MIB, SLOW_DISK_IOPS, TOPOLOGIES,
};
use crate::Result;

const SECOND: Duration = Duration::from_secs(1);

/// Shrinks the machine `seed` drew, each one booted `boots` times, and
/// prints what is left as the first line of a kept file.
pub fn run(seed: u64, boots: u64, boot_all: impl Fn(&[(u64, Draw)]) -> Vec<End>) -> Result {
    let boot = |draw: Draw| {
        let machines: Vec<_> = (0..boots).map(|_| (seed, draw)).collect();
        boot_all(&machines)
    };
    let drawn = Draw::from_seed(seed);
    let ends = boot(drawn);
    if ends.iter().all(|end| *end == End::Skipped) {
        return Err(format!("this host cannot boot the machine of seed {seed}").into());
    }
    let Some(error) = ends.iter().find_map(End::error) else {
        println!("chaos seed={seed} did not fail in {boots} boots: nothing to shrink");
        return Ok(());
    };
    let wanted = kind_of(error);
    let plainest = shrink(drawn, |draw| {
        let ends = boot(draw);
        ends.iter()
            .filter_map(End::error)
            .any(|error| kind_of(error) == wanted)
    });
    Err(format!(
        "seed {seed} fails with: {error}\na plainer machine that fails alike, to keep in \
         {}/{seed}.txt:\n{plainest}",
        super::KEPT_SEEDS
    )
    .into())
}

/// The first line of an `error` without what differs between two boots that
/// fail alike: its numbers and what stands in brackets, as the state of the
/// machine after `timed out` does.
fn kind_of(error: &str) -> String {
    let mut depth = 0_usize;
    let outside: String = error
        .lines()
        .next()
        .unwrap_or_default()
        .chars()
        .filter(|char| {
            match char {
                '(' | '[' => depth += 1,
                ')' | ']' => {
                    depth = depth.saturating_sub(1);
                    return false;
                }
                _ => {}
            }
            depth == 0
        })
        .collect();
    let words = outside
        .split_whitespace()
        .filter(|word| !word.contains("0x"));
    words
        .map(|word| word.replace(|char: char| char.is_ascii_digit(), ""))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Takes the first plainer machine that still `fails`, again and again,
/// until none does.
fn shrink(mut draw: Draw, fails: impl Fn(Draw) -> bool) -> Draw {
    while let Some(plainer) = plainer(draw).into_iter().find(|draw| fails(*draw)) {
        draw = plainer;
    }
    draw
}

/// The machines that differ from `draw` in one thing, which is plainer; of
/// each thing, the plainest first.
fn plainer(draw: Draw) -> Vec<Draw> {
    let interruptions = match draw.interruption {
        Some(interruption) => interruption.plainer(),
        None => Vec::new(),
    };
    let memories: &[u32] = match draw.interruption {
        Some(Interruption::LowMemory(_)) => &LOW_MEMORY_MIB,
        _ => &MEMORY_MIB,
    };
    let interrupted = interruptions.into_iter().map(|interruption| Draw {
        interruption,
        ..draw
    });
    let topologies = before(&TOPOLOGIES, &draw.topology)
        .iter()
        .map(|&topology| Draw { topology, ..draw });
    let models = before(CPU_MODELS, &draw.cpu)
        .iter()
        .map(|&cpu| Draw { cpu, ..draw });
    let roomier = memories
        .iter()
        .rev()
        .take_while(|memory| **memory > draw.memory_mib)
        .map(|&memory_mib| Draw {
            memory_mib,
            interruption: match draw.interruption {
                Some(Interruption::LowMemory(_)) => Some(Interruption::LowMemory(memory_mib)),
                other => other,
            },
            ..draw
        });
    interrupted
        .chain(topologies)
        .chain(models)
        .chain(roomier)
        .collect()
}

/// The entries of `list`, whose plainest come first, before `current`.
fn before<'a, T: PartialEq>(list: &'a [T], current: &T) -> &'a [T] {
    let at = list.iter().position(|entry| entry == current);
    &list[..at.unwrap_or_default()]
}

/// Half of `span`, in whole milliseconds, as a line prints it.
fn half(span: Duration) -> Duration {
    Duration::from_millis(u64::try_from(span.as_millis()).unwrap_or(u64::MAX) / 2)
}

/// Half of `span` in whole seconds, at least one.
fn half_in_seconds(span: Duration) -> Duration {
    SECOND * u32::try_from(span.as_secs() / 2).map_or(1, |half| half.max(1))
}

impl Interruption {
    /// Plainer interruptions, the plainest first: none at all, except for a
    /// machine short of memory, which `plainer` gives more; then one that
    /// comes at the start or in the first file, once, or half as late or long.
    fn plainer(self) -> Vec<Option<Self>> {
        let mut kinds = match self {
            Self::LowMemory(_) => return Vec::new(),
            Self::BadNetwork(_)
            | Self::BrokenSlots(_)
            | Self::FlushCuts(_)
            | Self::SealCut(..)
            | Self::RefusedFrame(_) => Vec::new(),
            Self::Reset(after) => vec![Self::Reset(Duration::ZERO), Self::Reset(half(after))],
            Self::TpmLost(broken, after) => vec![
                Self::TpmLost(broken, Duration::ZERO),
                Self::TpmLost(broken, half(after)),
            ],
            Self::PowerCut(file, after) => vec![
                Self::PowerCut(0, after),
                Self::PowerCut(file, Duration::ZERO),
                Self::PowerCut(file, half(after)),
            ],
            Self::DiskLost(file, after) => vec![
                Self::DiskLost(0, after),
                Self::DiskLost(file, Duration::ZERO),
                Self::DiskLost(file, half(after)),
            ],
            Self::DiskFull(_) => vec![Self::DiskFull(0)],
            Self::CutWhileRecovering(file, after, recovering) => vec![
                Self::PowerCut(file, after),
                Self::CutWhileRecovering(0, after, recovering),
                Self::CutWhileRecovering(file, Duration::ZERO, recovering),
                Self::CutWhileRecovering(file, after, recovering / 2),
            ],
            Self::Freeze(file, pause) => vec![
                Self::Freeze(0, pause),
                Self::Freeze(file, SECOND),
                Self::Freeze(file, half_in_seconds(pause)),
            ],
            Self::SlowDisk(file, iops) => vec![
                Self::SlowDisk(0, iops),
                Self::SlowDisk(file, SLOW_DISK_IOPS.1),
            ],
            Self::RottenBits(flips, places) => vec![
                Self::RottenBits(1, places),
                Self::RottenBits((flips / 2).max(1), places),
            ],
            Self::DiskError(failing, _, pick) => vec![Self::DiskError(failing, true, pick)],
            Self::LinkDown(down) => {
                vec![
                    Self::LinkDown(SECOND),
                    Self::LinkDown(half_in_seconds(down)),
                ]
            }
        };
        kinds.retain(|kind| *kind != self);
        kinds.dedup();
        iter::once(None)
            .chain(kinds.into_iter().map(Some))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failure_on_every_machine_shrinks_to_the_plainest() {
        for seed in 0..2000 {
            let drawn = Draw::from_seed(seed);
            let expected = match drawn.interruption {
                Some(Interruption::LowMemory(_)) => {
                    "cpus=1 online=1 memory=160 cpu=qemu64 low-memory"
                }
                _ => "cpus=1 online=1 memory=1024 cpu=qemu64",
            };
            assert_eq!(shrink(drawn, |_| true).to_string(), expected, "seed {seed}");
        }
    }

    #[test]
    fn keeps_what_the_failure_needs() {
        let shrunk = |line: &str, fails: fn(Draw) -> bool| {
            shrink(Draw::parse(line).expect(line), fails).to_string()
        };
        assert_eq!(
            shrunk(
                "cpus=4 online=4 memory=224 cpu=max power-cut=file-9+57ms",
                |draw| draw.topology.cpus > 1
                    && matches!(draw.interruption, Some(Interruption::PowerCut(_, after)) if after.as_millis() > 10),
            ),
            "cpus=2 online=2 memory=1024 cpu=qemu64 power-cut=file-0+14ms"
        );
        assert_eq!(
            shrunk("cpus=2 online=1 memory=80 cpu=max low-memory", |draw| draw
                .memory_mib
                < 112
                && draw.cpu == "max",),
            "cpus=1 online=1 memory=80 cpu=max low-memory"
        );
        let nothing_else = "cpus=3 online=3 memory=256 cpu=max link-down=20s";
        assert_eq!(shrunk(nothing_else, |_| false), nothing_else);
    }

    #[test]
    fn every_plainer_machine_differs_and_reads_back_from_its_line() {
        for draw in (0..5000).map(Draw::from_seed) {
            for plain in plainer(draw) {
                assert_ne!(plain, draw);
                assert_eq!(Draw::parse(&plain.to_string()), Some(plain), "{plain}");
            }
        }
    }

    #[test]
    fn two_errors_that_differ_in_their_numbers_are_of_one_kind() {
        assert_eq!(
            kind_of("no prompt in 31 s\nlog"),
            kind_of("no prompt in 7 s")
        );
        assert_ne!(kind_of("no prompt in 31 s"), kind_of("fault at 31"));
    }

    #[test]
    fn any_boot_that_fails_alike_shrinks_the_machine() {
        let failed = |error: &str| End::Failed(error.to_owned());
        let said = |ends: &[End]| {
            run(5, 2, |machines| {
                assert_eq!(machines, [machines[0]; 2]);
                assert_eq!(machines[0].0, 5);
                if machines[0].1 == Draw::from_seed(5) {
                    vec![End::Passed, failed("no prompt in 3 s")]
                } else {
                    ends.to_vec()
                }
            })
            .unwrap_err()
            .to_string()
        };
        let plainest = "\ncpus=1 online=1 memory=1024 cpu=qemu64";
        let alike = [failed("another"), failed("no prompt in 9 s")];
        assert!(said(&alike).ends_with(plainest));
        assert!(said(&alike).contains("no prompt in 3 s"));
        assert!(!said(&[failed("another"), End::Passed]).ends_with(plainest));
    }

    #[test]
    fn a_seed_that_does_not_fail_is_left_alone() {
        assert!(run(5, 2, |_| vec![End::Passed, End::Skipped]).is_ok());
        assert!(run(5, 2, |_| vec![End::Skipped, End::Skipped]).is_err());
    }
}
