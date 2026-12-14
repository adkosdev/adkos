//! `cargo xtask nightly` runs every stage, even after one fails, and leaves
//! a report a person reads in a minute: the machine it ran on, and how each
//! stage ended and how long it took. The workflow shows the report on the
//! page of the run.

use std::fmt::Write as _;
use std::fs;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

use crate::{Result, build, qemu};

/// A stage of the night: its name and what runs it.
pub type Stage = (&'static str, fn() -> Result);

/// How a stage ended.
struct Outcome {
    stage: &'static str,
    result: Result,
    took: Duration,
}

/// Runs each of `stages` in turn, whatever the ones before it did, and
/// fails if one failed. The report is written again after every stage, so
/// that a night cut short still leaves what it had finished.
pub fn run(stages: &[Stage]) -> Result {
    let machine = machine_facts();
    let directory = build::target_directory().join("nightly");
    fs::create_dir_all(&directory)?;
    let mut outcomes = Vec::new();
    for stage in stages {
        outcomes.push(timed(stage));
        fs::write(directory.join("report.md"), render(&machine, &outcomes))?;
    }
    print!("{}", render(&machine, &outcomes));
    verdict(&outcomes)
}

/// Runs one stage and says at once if it failed, beside its own output.
fn timed((stage, run): &Stage) -> Outcome {
    let start = Instant::now();
    let result = run();
    if let Err(error) = &result {
        eprintln!("nightly: {stage} failed: {error}");
    }
    Outcome {
        stage,
        result,
        took: start.elapsed(),
    }
}

/// Fails with the names of the stages that failed.
fn verdict(outcomes: &[Outcome]) -> Result {
    let failed: Vec<&str> = outcomes
        .iter()
        .filter(|outcome| outcome.result.is_err())
        .map(|outcome| outcome.stage)
        .collect();
    if failed.is_empty() {
        Ok(())
    } else {
        Err(format!("nightly stages failed: {}", failed.join(", ")).into())
    }
}

/// What the report says of the machine: a name and a value per line.
fn machine_facts() -> Vec<(&'static str, String)> {
    let read = |path: &str| fs::read_to_string(path).unwrap_or_default();
    let cores = thread::available_parallelism().map_or(0, usize::from);
    let qemu = qemu::version().map_or_else(
        || "none".to_owned(),
        |(major, minor)| format!("{major}.{minor}"),
    );
    vec![
        (
            "commit",
            first_line_of(Command::new("git").args(["rev-parse", "HEAD"])),
        ),
        ("cpu", field(&read("/proc/cpuinfo"), "model name")),
        ("cores", cores.to_string()),
        ("memory", field(&read("/proc/meminfo"), "MemTotal")),
        ("kvm", if qemu::has_kvm() { "yes" } else { "no" }.to_owned()),
        ("qemu", qemu),
        (
            "rustc",
            first_line_of(Command::new("rustc").arg("--version")),
        ),
        (
            "nightly rustc",
            first_line_of(Command::new("rustup").args([
                "run",
                &crate::nightly_toolchain(),
                "rustc",
                "--version",
            ])),
        ),
    ]
}

/// The first line `command` prints, or `unknown` if it cannot run.
fn first_line_of(command: &mut Command) -> String {
    command
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| {
            String::from_utf8_lossy(&output.stdout)
                .lines()
                .next()
                .map(str::to_owned)
        })
        .unwrap_or_else(|| "unknown".to_owned())
}

/// The value of the first `name: value` line of `text`, as `/proc/cpuinfo`
/// and `/proc/meminfo` write them, or `unknown`.
fn field(text: &str, name: &str) -> String {
    text.lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(key, _)| key.trim() == name)
        .map_or_else(
            || "unknown".to_owned(),
            |(_, value)| value.trim().to_owned(),
        )
}

/// The report, as Markdown.
fn render(machine: &[(&str, String)], outcomes: &[Outcome]) -> String {
    let mut report = String::from("# Nightly report\n\n| Machine | |\n|---|---|\n");
    for (name, value) in machine {
        let _ = writeln!(report, "| {name} | {value} |");
    }
    report.push_str("\n| Stage | Result | Time |\n|---|---|---|\n");
    for outcome in outcomes {
        let result = if outcome.result.is_ok() {
            "ok"
        } else {
            "FAILED"
        };
        let _ = writeln!(
            report,
            "| {} | {result} | {} |",
            outcome.stage,
            clock(outcome.took)
        );
    }
    for outcome in outcomes {
        if let Err(error) = &outcome.result {
            let _ = writeln!(report, "\n{} failed:\n\n```\n{error}\n```", outcome.stage);
        }
    }
    report
}

/// A duration as hours, minutes and seconds.
fn clock(took: Duration) -> String {
    let seconds = took.as_secs();
    format!(
        "{} h {:02} min {:02} s",
        seconds / 3600,
        seconds / 60 % 60,
        seconds % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_a_field_of_proc() {
        let cpuinfo = "processor\t: 0\nmodel name\t: Some CPU 3000\nmodel name\t: Other\n";
        assert_eq!(field(cpuinfo, "model name"), "Some CPU 3000");
        assert_eq!(field("MemTotal:  16000 kB\n", "MemTotal"), "16000 kB");
        assert_eq!(field(cpuinfo, "MemTotal"), "unknown");
    }

    #[test]
    fn writes_a_duration_as_a_clock() {
        assert_eq!(clock(Duration::from_secs(3 * 3600 + 62)), "3 h 01 min 02 s");
        assert_eq!(clock(Duration::from_millis(900)), "0 h 00 min 00 s");
    }

    #[test]
    fn the_report_lists_the_machine_and_each_stage_with_its_failure() {
        let outcomes = [
            Outcome {
                stage: "fuzz",
                result: Ok(()),
                took: Duration::from_secs(61),
            },
            Outcome {
                stage: "mutants",
                result: Err("2 mutants missed".into()),
                took: Duration::from_hours(2),
            },
        ];
        let report = render(&[("cores", "4".to_owned())], &outcomes);
        assert_eq!(
            report,
            "# Nightly report\n\n| Machine | |\n|---|---|\n| cores | 4 |\n\n\
             | Stage | Result | Time |\n|---|---|---|\n\
             | fuzz | ok | 0 h 01 min 01 s |\n\
             | mutants | FAILED | 2 h 00 min 00 s |\n\n\
             mutants failed:\n\n```\n2 mutants missed\n```\n"
        );
    }

    #[test]
    fn the_night_fails_with_the_names_of_the_stages_that_failed() {
        let stages: [Stage; 3] = [
            ("first", || Err("broken".into())),
            ("second", || Ok(())),
            ("third", || Err("broken too".into())),
        ];
        let outcomes: Vec<Outcome> = stages.iter().map(timed).collect();
        let error = verdict(&outcomes).map_err(|error| error.to_string());
        assert_eq!(error, Err("nightly stages failed: first, third".to_owned()));
        assert_eq!(verdict(&outcomes[1..2]).ok(), Some(()));
    }
}
