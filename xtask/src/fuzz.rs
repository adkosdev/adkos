//! `cargo xtask fuzz`: every fuzz target in `fuzz/`, with checks that each
//! still gets past the first checks of what it attacks. A target whose
//! inputs stop at a checksum, a magic number or a length limit runs for
//! hours and finds nothing; two checks catch that:
//! - the seeds and saved regressions of each target must reach at least the
//!   code edges its file's [`FLOOR`] line gives;
//! - a run of [`NIGHTLY_SECONDS`] or more after which the corpus reaches no
//!   more code than before prints a warning, as that target may be stuck
//!   (or saturated).

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use crate::{Result, build, nightly_cargo, nightly_toolchain, run};

/// How long ci-full fuzzes each target.
pub const SHORT_SECONDS: u32 = 10;
/// How long the nightly fuzzes each target, and the shortest run after
/// which a target that reached no new code is reported.
pub const NIGHTLY_SECONDS: u32 = 600;
/// The line of a target's file that gives the code edges its seeds and
/// regressions reached when last measured, less about 5 %: a target that
/// builds its inputs once (a formatted volume, say) reaches much of its code
/// before any input is read, so a wider slack would let a target whose
/// inputs stop at the first check pass. Raise it when a target goes deeper;
/// lower it only with the reason in the pull request.
const FLOOR: &str = "//! Coverage: at least ";

/// The fuzz targets: one file each in `fuzz/fuzz_targets/`, named like the
/// target, sorted by name. A new target needs no list to edit.
pub fn targets(fuzz: &Path) -> Result<Vec<String>> {
    let mut targets = Vec::new();
    for entry in std::fs::read_dir(fuzz.join("fuzz_targets"))? {
        let path = entry?.path();
        if !path.is_file() || path.extension().is_none_or(|extension| extension != "rs") {
            continue;
        }
        let name = path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .filter(|name| !name.starts_with('.'))
            .ok_or_else(|| format!("{} is not a fuzz target name", path.display()))?;
        targets.push(name.to_owned());
    }
    targets.sort_unstable();
    Ok(targets)
}

/// The code edges `target`'s seeds and regressions must reach, from the
/// [`FLOOR`] line of its file.
pub fn floor(fuzz: &Path, target: &str) -> Result<u32> {
    let path = fuzz.join("fuzz_targets").join(format!("{target}.rs"));
    let text = std::fs::read_to_string(&path)?;
    text.lines()
        .find_map(|line| line.strip_prefix(FLOOR))
        .and_then(|rest| rest.split_whitespace().next())
        .and_then(|edges| edges.replace(',', "").parse().ok())
        .ok_or_else(|| {
            format!(
                "{} has no `{FLOOR}<n> code edges` line: measure its seeds with `cargo fuzz run {target} fuzz/seeds/{target} fuzz/regressions/{target} -- -runs=0` and give about 95 % of the INITED cov: number",
                path.display()
            )
            .into()
        })
}

/// Fuzzes every target for `seconds`, as many at a time as the machine has
/// CPUs, since a libFuzzer run uses one. The targets are built first, in one
/// cargo run, so that no job waits for another's build. Crashes land in
/// `fuzz/artifacts/<target>/`.
pub fn run_all(seconds: u32) -> Result {
    let toolchain = nightly_toolchain();
    let host = host_triple(&toolchain)?;
    let targets = targets(&fuzz_dir())?;
    run(nightly_cargo(&toolchain).args(["fuzz", "build", "--target", &host]))
        .map_err(|error| with_hint(&error.to_string(), &toolchain))?;
    let next = AtomicUsize::new(0);
    let workers = thread::available_parallelism().map_or(1, usize::from);
    let failures: Vec<String> = thread::scope(|scope| {
        let jobs: Vec<_> = (0..workers.min(targets.len()))
            .map(|_| scope.spawn(|| targets_from(&targets, &next, &toolchain, &host, seconds)))
            .collect();
        jobs.into_iter().filter_map(failure_of).collect()
    });
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("\n").into())
    }
}

fn fuzz_dir() -> PathBuf {
    build::workspace().join("fuzz")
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
fn targets_from(
    targets: &[String],
    next: &AtomicUsize,
    toolchain: &str,
    host: &str,
    seconds: u32,
) -> Result {
    while let Some(name) = targets.get(next.fetch_add(1, Ordering::Relaxed)) {
        let fuzz = Fuzz {
            toolchain,
            host,
            name,
        };
        fuzz.check_seeds(floor(&fuzz_dir(), name)?)?;
        if seconds < NIGHTLY_SECONDS {
            fuzz.run(seconds)?;
            continue;
        }
        let before = fuzz.coverage(&fuzz.everything()?)?;
        fuzz.run(seconds)?;
        if fuzz.coverage(&fuzz.everything()?)? <= before {
            warn_stuck(name, seconds);
        }
    }
    Ok(())
}

/// A GitHub Actions warning that `name` reached no new code in `seconds`.
/// The corpus is replayed before and after rather than its files counted,
/// because libFuzzer also writes a file when it only shrinks an input. A
/// target whose corpus is already saturated looks the same, so this is a
/// hint to look, not a failure.
fn warn_stuck(name: &str, seconds: u32) {
    println!(
        "::warning title=fuzz {name} may be stuck::{name} reached no new code in {seconds} s; its inputs may stop at an early check, or its corpus is saturated"
    );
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

    /// The corpus that grows, which libFuzzer writes to and the CI caches.
    fn corpus(&self) -> Result<PathBuf> {
        let corpus = fuzz_dir().join("corpus").join(self.name);
        std::fs::create_dir_all(&corpus)?;
        Ok(corpus)
    }

    /// The hand-made seeds and saved regressions in the repository. The
    /// seeds must exist: without any folder cargo-fuzz would read the corpus
    /// instead.
    fn kept(&self) -> Result<Vec<PathBuf>> {
        let seeds = fuzz_dir().join("seeds").join(self.name);
        if !seeds.is_dir() {
            return Err(format!("{}: {} is missing", self.name, seeds.display()).into());
        }
        let regressions = fuzz_dir().join("regressions").join(self.name);
        Ok([seeds]
            .into_iter()
            .chain(Some(regressions).filter(|folder| folder.is_dir()))
            .collect())
    }

    /// The corpus first, as libFuzzer writes new inputs to the first folder,
    /// then the seeds and regressions, which every run replays first.
    fn everything(&self) -> Result<Vec<PathBuf>> {
        let mut folders = vec![self.corpus()?];
        folders.extend(self.kept()?);
        Ok(folders)
    }

    fn run(&self, seconds: u32) -> Result {
        let mut fuzz = self.command();
        fuzz.args(self.everything()?)
            .arg("--")
            .arg(format!("-max_total_time={seconds}"));
        run(&mut fuzz).map_err(|error| with_hint(&error.to_string(), self.toolchain).into())
    }

    /// Fails when the seeds and regressions reach fewer code edges than
    /// `floor`.
    fn check_seeds(&self, floor: u32) -> Result {
        let reached = self.coverage(&self.kept()?)?;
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

    /// The code edges the inputs in `folders` reach, replayed without
    /// fuzzing.
    fn coverage(&self, folders: &[PathBuf]) -> Result<u32> {
        let output = self
            .command()
            .args(folders)
            .args(["--", "-runs=0"])
            .output()
            .map_err(|error| with_hint(&error.to_string(), self.toolchain))?;
        let log = String::from_utf8_lossy(&output.stderr);
        if !output.status.success() {
            return Err(format!(
                "{}: replaying its inputs failed with {}\n{log}",
                self.name, output.status
            )
            .into());
        }
        initial_coverage(&log).ok_or_else(|| {
            format!(
                "{}: libFuzzer printed no INITED cov: line\n{log}",
                self.name
            )
            .into()
        })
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
    use super::{floor, initial_coverage, targets};
    use crate::Result;

    #[test]
    fn the_coverage_libfuzzer_starts_with_is_read() {
        let log = "INFO: seed corpus: files: 48\n#50\tINITED cov: 1373 ft: 3973 corp: 48/1914b exec/s: 0\n#50\tDONE   cov: 1400 ft: 4000\n";
        assert_eq!(initial_coverage(log), Some(1373));
        assert_eq!(initial_coverage("#2\tDONE cov: 19\n"), None);
        assert_eq!(initial_coverage("#2\tINITED cov: \n"), None);
        assert_eq!(initial_coverage(""), None);
    }

    #[test]
    fn every_fuzz_target_gives_its_coverage_floor() -> Result {
        let fuzz = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../fuzz");
        for target in targets(&fuzz)? {
            assert!(floor(&fuzz, &target)? > 0, "{target} has a floor of 0");
        }
        Ok(())
    }
}
