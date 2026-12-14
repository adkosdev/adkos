//! The nights before this one, one line each in `history.tsv`: the commit,
//! the CPU, and each stage with how it ended and how many seconds it took.
//! The report compares a night with them.

use std::fs;
use std::io;
use std::path::Path;

/// How many earlier passes of a stage its usual time is taken from.
const USUAL_OVER: usize = 7;

/// One night, as the file keeps it.
#[derive(Debug, PartialEq, Eq)]
pub struct Night {
    pub commit: String,
    pub cpu: String,
    pub stages: Vec<StageRun>,
}

/// One stage of one night.
#[derive(Debug, PartialEq, Eq)]
pub struct StageRun {
    pub name: String,
    pub passed: bool,
    pub seconds: u64,
}

impl Night {
    /// Whether every stage passed.
    pub fn is_clean(&self) -> bool {
        self.stages.iter().all(|stage| stage.passed)
    }

    fn seconds_of_pass(&self, stage: &str) -> Option<u64> {
        self.stages
            .iter()
            .find(|run| run.name == stage && run.passed)
            .map(|run| run.seconds)
    }

    fn line(&self) -> String {
        let mut fields = vec![self.commit.clone(), self.cpu.clone()];
        fields.extend(self.stages.iter().map(StageRun::field));
        fields.join("\t")
    }

    fn parse(line: &str) -> Option<Self> {
        let mut fields = line.split('\t');
        let commit = fields.next()?.to_owned();
        let cpu = fields.next()?.to_owned();
        let stages = fields.map(StageRun::parse).collect::<Option<_>>()?;
        Some(Self {
            commit,
            cpu,
            stages,
        })
    }
}

impl StageRun {
    fn field(&self) -> String {
        let result = if self.passed { "ok" } else { "failed" };
        format!("{}:{result}:{}", self.name, self.seconds)
    }

    fn parse(field: &str) -> Option<Self> {
        let mut parts = field.rsplitn(3, ':');
        let seconds = parts.next()?.parse().ok()?;
        let passed = match parts.next()? {
            "ok" => true,
            "failed" => false,
            _ => return None,
        };
        let name = parts.next()?.to_owned();
        Some(Self {
            name,
            passed,
            seconds,
        })
    }
}

/// The nights `path` keeps, oldest first; none if there is no file. A line
/// that cannot be read is left out.
pub fn load(path: &Path) -> io::Result<Vec<Night>> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(read(&text)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(error),
    }
}

fn read(text: &str) -> Vec<Night> {
    text.lines().filter_map(Night::parse).collect()
}

/// Writes `nights` to `path`.
pub fn save(path: &Path, nights: &[Night]) -> io::Result<()> {
    fs::write(path, written(nights))
}

fn written(nights: &[Night]) -> String {
    nights.iter().map(|night| night.line() + "\n").collect()
}

/// How long `stage` took the last time it passed on `cpu`.
pub fn last_seconds(nights: &[Night], cpu: &str, stage: &str) -> Option<u64> {
    passes(nights, cpu, stage).next()
}

/// The median time of the last passes of `stage` on `cpu`.
pub fn usual_seconds(nights: &[Night], cpu: &str, stage: &str) -> Option<u64> {
    let mut seconds: Vec<u64> = passes(nights, cpu, stage).take(USUAL_OVER).collect();
    seconds.sort_unstable();
    seconds.get(seconds.len() / 2).copied()
}

/// The times of the passes of `stage` on `cpu`, newest first.
fn passes<'a>(nights: &'a [Night], cpu: &'a str, stage: &'a str) -> impl Iterator<Item = u64> + 'a {
    nights
        .iter()
        .rev()
        .filter(move |night| night.cpu == cpu)
        .filter_map(move |night| night.seconds_of_pass(stage))
}

/// How many of the newest nights in a row were clean.
pub fn clean_in_a_row(nights: &[Night]) -> usize {
    nights
        .iter()
        .rev()
        .take_while(|night| night.is_clean())
        .count()
}

/// Whether `stage` passed on the newest night that ran it.
pub fn passed_last(nights: &[Night], stage: &str) -> bool {
    nights
        .iter()
        .rev()
        .find_map(|night| night.stages.iter().find(|run| run.name == stage))
        .is_some_and(|run| run.passed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn night(cpu: &str, stages: &[(&str, bool, u64)]) -> Night {
        Night {
            commit: "abc".to_owned(),
            cpu: cpu.to_owned(),
            stages: stages
                .iter()
                .map(|&(name, passed, seconds)| StageRun {
                    name: name.to_owned(),
                    passed,
                    seconds,
                })
                .collect(),
        }
    }

    #[test]
    fn a_night_reads_back_as_it_was_written() {
        let nights = [night(
            "Some CPU",
            &[("fuzz", true, 61), ("kasan", false, 7)],
        )];
        let text = written(&nights);
        assert_eq!(text, "abc\tSome CPU\tfuzz:ok:61\tkasan:failed:7\n");
        assert_eq!(read(&text), nights);
    }

    #[test]
    fn a_line_that_cannot_be_read_is_left_out() {
        let text = "abc\tcpu\tfuzz:ok:1\nabc\nabc\tcpu\tfuzz:maybe:1\nabc\tcpu\tfuzz:ok:soon\n";
        assert_eq!(read(text), [night("cpu", &[("fuzz", true, 1)])]);
    }

    #[test]
    fn a_stage_name_may_hold_a_colon() {
        let nights = [night("cpu", &[("fuzz: wire", true, 1)])];
        assert_eq!(read(&written(&nights)), nights);
    }

    #[test]
    fn the_usual_time_of_an_even_number_of_passes_is_the_upper_middle() {
        let nights = [
            night("a", &[("fuzz", true, 10)]),
            night("a", &[("fuzz", true, 30)]),
        ];
        assert_eq!(usual_seconds(&nights, "a", "fuzz"), Some(30));
    }

    #[test]
    fn times_come_from_passes_on_the_same_cpu() {
        let nights = [
            night("a", &[("fuzz", true, 10)]),
            night("a", &[("fuzz", true, 30)]),
            night("a", &[("fuzz", true, 20)]),
            night("a", &[("fuzz", false, 1)]),
            night("b", &[("fuzz", true, 99)]),
        ];
        assert_eq!(last_seconds(&nights, "a", "fuzz"), Some(20));
        assert_eq!(usual_seconds(&nights, "a", "fuzz"), Some(20));
        assert_eq!(usual_seconds(&nights, "c", "fuzz"), None);
        assert_eq!(last_seconds(&nights, "a", "kasan"), None);
    }

    #[test]
    fn the_usual_time_looks_at_the_last_passes_only() {
        let mut nights = vec![night("a", &[("fuzz", true, 1000)])];
        nights.extend((0..USUAL_OVER).map(|_| night("a", &[("fuzz", true, 5)])));
        assert_eq!(usual_seconds(&nights, "a", "fuzz"), Some(5));
    }

    #[test]
    fn counts_the_clean_nights_since_the_last_failure() {
        let clean = || night("a", &[("fuzz", true, 1)]);
        let failed = || night("a", &[("fuzz", false, 1)]);
        assert_eq!(clean_in_a_row(&[failed(), clean(), clean()]), 2);
        assert_eq!(clean_in_a_row(&[clean(), failed()]), 0);
        assert_eq!(clean_in_a_row(&[]), 0);
        assert!(passed_last(&[failed(), clean()], "fuzz"));
        assert!(!passed_last(&[clean(), failed()], "fuzz"));
        assert!(!passed_last(&[clean()], "kasan"));
    }
}
