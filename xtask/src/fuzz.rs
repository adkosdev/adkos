//! `cargo xtask fuzz`: every fuzz target in `fuzz/`, with checks that each
//! still gets past the first checks of what it attacks. A target whose
//! inputs stop at a checksum, a magic number or a length limit runs for
//! hours and finds nothing; two checks catch that:
//! - the seeds and saved regressions of each target must reach at least the
//!   code they reached when its floor was set ([`Target::seed_coverage`]);
//! - a run of [`NIGHTLY_SECONDS`] that adds nothing to a target's corpus is
//!   reported, as that target is likely stuck.

use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use crate::{Result, build, nightly_cargo, nightly_toolchain, run};

/// A fuzz target and the code edges its seeds and regressions reached,
/// less a fifth for changes of toolchain, when the floor was last set.
/// Raise a floor when a target goes deeper; lower one only with the reason
/// in the pull request.
pub struct Target {
    pub name: &'static str,
    pub seed_coverage: u32,
}

const fn target(name: &'static str, seed_coverage: u32) -> Target {
    Target {
        name,
        seed_coverage,
    }
}

const TARGETS: [Target; 13] = [
    target("dns_answer", 104),
    target("fs_image", 1098),
    target("net_frames", 77),
    target("pci_config", 295),
    target("protocols", 483),
    target("ring_ops", 107),
    target("serve_block", 156),
    target("serve_file", 685),
    target("serve_socket", 508),
    target("tpm_responses", 685),
    target("usb_descriptors", 115),
    target("vault_header", 368),
    target("wire_echo", 97),
];

/// How long ci-full fuzzes each target.
pub const SHORT_SECONDS: u32 = 10;
/// How long the nightly fuzzes each target, and the shortest run after
/// which a target that added nothing to its corpus is reported.
pub const NIGHTLY_SECONDS: u32 = 600;

#[cfg(test)]
pub fn names() -> impl Iterator<Item = &'static str> {
    TARGETS.iter().map(|target| target.name)
}

/// Fuzzes every target for `seconds`, as many at a time as the machine has
/// CPUs, since a libFuzzer run uses one. The targets are built first, in one
/// cargo run, so that no job waits for another's build. Crashes land in
/// `fuzz/artifacts/<target>/`.
pub fn run_all(seconds: u32) -> Result {
    let toolchain = nightly_toolchain();
    let host = host_triple(&toolchain)?;
    run(nightly_cargo(&toolchain).args(["fuzz", "build", "--target", &host]))
        .map_err(|error| with_hint(&error.to_string(), &toolchain))?;
    let next = AtomicUsize::new(0);
    let workers = thread::available_parallelism().map_or(1, usize::from);
    let failures: Vec<String> = thread::scope(|scope| {
        let jobs: Vec<_> = (0..workers.min(TARGETS.len()))
            .map(|_| scope.spawn(|| targets_from(&next, &toolchain, &host, seconds)))
            .collect();
        jobs.into_iter().filter_map(failure_of).collect()
    });
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("\n").into())
    }
}

/// What went wrong in a finished fuzz job, if anything.
fn failure_of(job: thread::ScopedJoinHandle<Result>) -> Option<String> {
    match job.join() {
        Ok(outcome) => outcome.err().map(|error| error.to_string()),
        Err(_) => Some("a fuzz job panicked".to_owned()),
    }
}

/// Takes targets from the shared list until none is left or one of its own
/// fails; the other jobs go on with the rest.
fn targets_from(next: &AtomicUsize, toolchain: &str, host: &str, seconds: u32) -> Result {
    while let Some(target) = TARGETS.get(next.fetch_add(1, Ordering::Relaxed)) {
        let fuzz = Fuzz {
            toolchain,
            host,
            name: target.name,
        };
        fuzz.check_seeds(target.seed_coverage)?;
        let before = fuzz.corpus_size()?;
        fuzz.run(seconds)?;
        if seconds >= NIGHTLY_SECONDS && fuzz.corpus_size()? == before {
            println!(
                "::warning title=fuzz {name} is stuck::{name} added nothing to its corpus in {seconds} s; its inputs likely stop at an early check",
                name = target.name
            );
        }
    }
    Ok(())
}

/// One target, fuzzed with one toolchain for one host.
struct Fuzz<'a> {
    toolchain: &'a str,
    host: &'a str,
    name: &'a str,
}

impl Fuzz<'_> {
    fn command(&self) -> Command {
        let mut command = nightly_cargo(self.toolchain);
        command.args(["fuzz", "run", "--target", self.host, self.name]);
        command
    }

    fn fuzz_dir() -> PathBuf {
        build::workspace().join("fuzz")
    }

    /// The corpus that grows, which libFuzzer writes to and the CI caches.
    fn corpus(&self) -> Result<PathBuf> {
        let corpus = Self::fuzz_dir().join("corpus").join(self.name);
        std::fs::create_dir_all(&corpus)?;
        Ok(corpus)
    }

    /// The hand-made seeds and saved regressions in the repository.
    fn kept(&self) -> Vec<PathBuf> {
        ["seeds", "regressions"]
            .map(|kind| Self::fuzz_dir().join(kind).join(self.name))
            .into_iter()
            .filter(|folder| folder.is_dir())
            .collect()
    }

    fn corpus_size(&self) -> Result<usize> {
        Ok(std::fs::read_dir(self.corpus()?)?.count())
    }

    /// Fuzzes from the corpus, the seeds and the regressions, which every
    /// run replays first.
    fn run(&self, seconds: u32) -> Result {
        let mut fuzz = self.command();
        fuzz.arg(self.corpus()?)
            .args(self.kept())
            .arg("--")
            .arg(format!("-max_total_time={seconds}"));
        run(&mut fuzz).map_err(|error| with_hint(&error.to_string(), self.toolchain).into())
    }

    /// Fails when the seeds and regressions reach fewer code edges than
    /// `floor`.
    fn check_seeds(&self, floor: u32) -> Result {
        let output = self
            .command()
            .args(self.kept())
            .args(["--", "-runs=0"])
            .output()?;
        let log = String::from_utf8_lossy(&output.stderr);
        let reached = initial_coverage(&log)
            .ok_or_else(|| format!("{}: libFuzzer reported no coverage\n{log}", self.name))?;
        if reached >= floor {
            Ok(())
        } else {
            Err(format!(
                "{}: its seeds and regressions reach {reached} code edges, below its floor of {floor}; a change to the target or to what it reads stops them at an early check",
                self.name
            )
            .into())
        }
    }
}

/// The code edges libFuzzer covered once it ran its starting inputs, from
/// its `INITED cov: <n>` line.
fn initial_coverage(log: &str) -> Option<u32> {
    log.lines()
        .find_map(|line| line.split_once("INITED cov: "))
        .and_then(|(_, rest)| rest.split_whitespace().next())
        .and_then(|edges| edges.parse().ok())
}

/// The toolchain's host triple. cargo-fuzz defaults to the triple it was
/// built for, which is musl for prebuilt binaries, and the sanitizer cannot
/// link against static musl.
fn host_triple(toolchain: &str) -> Result<String> {
    let output = Command::new("rustup")
        .args(["run", toolchain, "rustc", "-vV"])
        .output()?;
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .find_map(|line| line.strip_prefix("host: "))
        .map(str::to_owned)
        .ok_or_else(|| format!("rustc on {toolchain} reports no host triple").into())
}

/// `error` with what fuzzing needs installed, in case a tool is missing.
fn with_hint(error: &str, toolchain: &str) -> String {
    format!(
        "{error}\nif a tool is missing, fuzz needs: cargo install --locked cargo-fuzz && rustup toolchain install {toolchain}"
    )
}

#[cfg(test)]
mod tests {
    use super::{TARGETS, initial_coverage};

    #[test]
    fn the_coverage_libfuzzer_starts_with_is_read() {
        let log = "INFO: seed corpus: files: 48\n#50\tINITED cov: 1373 ft: 3973 corp: 48/1914b exec/s: 0\n#50\tDONE   cov: 1400 ft: 4000\n";
        assert_eq!(initial_coverage(log), Some(1373));
        assert_eq!(initial_coverage("#2\tDONE cov: 19\n"), None);
    }

    #[test]
    fn targets_are_sorted_and_have_floors() {
        assert!(TARGETS.windows(2).all(|pair| pair[0].name < pair[1].name));
        assert!(TARGETS.iter().all(|target| target.seed_coverage > 0));
    }
}
