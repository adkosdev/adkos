//! How long each Kani harness took, read from the terse output of a
//! parallel run. Runners differ in speed by twice or more, so a harness that
//! takes a fair share of the timeout on one runner can time out on a slower
//! one; it is reported on the run that made it slow, instead of failing
//! later as an intermittent.

/// The per-harness timeout `cargo xtask verify` gives Kani, in seconds.
pub const TIMEOUT_SECONDS: u32 = 600;

/// A harness slower than this is reported as a warning.
const SLOW_SECONDS: f64 = TIMEOUT_SECONDS as f64 / 5.0;

/// Each harness that finished and its verification time in seconds. Every
/// line of a parallel run starts with `Thread <n>: `, so a result belongs to
/// the harness that thread started last.
pub fn harness_times(log: &str) -> Vec<(String, f64)> {
    let mut started: Vec<(String, String)> = Vec::new();
    let mut finished = Vec::new();
    let mut lines = log.lines().peekable();
    while let Some(line) = lines.next() {
        let Some((thread, rest)) = line.strip_prefix("Thread ").and_then(|l| l.split_once(':'))
        else {
            continue;
        };
        if let Some(name) = rest.trim().strip_prefix("Checking harness ") {
            let name = name.trim_end_matches("...").to_owned();
            started.retain(|(each, _)| each != thread);
            started.push((thread.to_owned(), name));
        } else if rest.trim().is_empty() {
            let mut time = None;
            while let Some(next) = lines.next_if(|next| !next.starts_with("Thread ")) {
                time = time.or_else(|| verification_seconds(next));
            }
            let index = started.iter().position(|(each, _)| each == thread);
            if let (Some(time), Some(index)) = (time, index) {
                finished.push((started.remove(index).1, time));
            }
        }
    }
    finished
}

/// A warning for each harness in `times` slower than a fifth of the
/// timeout.
pub fn warnings(times: &[(String, f64)]) -> Vec<String> {
    times
        .iter()
        .filter(|(_, seconds)| *seconds > SLOW_SECONDS)
        .map(|(name, seconds)| {
            format!(
                "Kani harness {name} took {seconds:.0} s, over a fifth of the {TIMEOUT_SECONDS} s timeout: a slower runner may time it out; make it cheaper"
            )
        })
        .collect()
}

/// How many harnesses Kani says it verified, from its summary line
/// `Complete - <n> successfully verified harnesses, ...`.
pub fn verified(log: &str) -> Option<usize> {
    log.lines()
        .find_map(|line| line.trim().strip_prefix("Complete - "))?
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

fn verification_seconds(line: &str) -> Option<f64> {
    line.trim()
        .strip_prefix("Verification Time: ")?
        .strip_suffix('s')?
        .parse()
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOG: &str = "Thread 0: Checking harness a::slow...
Thread 1: Checking harness b::quick...
Thread 1:
VERIFICATION RESULT:
 ** 0 of 19 failed
VERIFICATION:- SUCCESSFUL
Verification Time: 0.69s
Thread 1: Checking harness c::middle...
Thread 0: 
VERIFICATION RESULT:
 ** 0 of 59 failed
VERIFICATION:- SUCCESSFUL
Verification Time: 211.3s
Thread 0: Checking harness d::covered...
Thread 0: 
VERIFICATION RESULT:
 ** 0 of 196 failed

 ** 1 of 1 cover properties satisfied


VERIFICATION:- SUCCESSFUL
Verification Time: 1.07s

Thread 1: 
CBMC failed
VERIFICATION:- FAILED
CBMC timed out.
";

    #[test]
    fn each_result_belongs_to_the_harness_its_thread_started() {
        assert_eq!(
            harness_times(LOG),
            [
                ("b::quick".to_owned(), 0.69),
                ("a::slow".to_owned(), 211.3),
                ("d::covered".to_owned(), 1.07)
            ]
        );
    }

    #[test]
    fn slow_harnesses_warn() {
        let times = [("quick".to_owned(), 10.0), ("slow".to_owned(), 130.0)];
        let warnings = warnings(&times);
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("slow took 130 s"));
    }

    #[test]
    fn the_summary_says_how_many_were_verified() {
        let summary = "Manual Harness Summary:\nComplete - 10 successfully verified harnesses, 1 failures, 11 total.\n";
        assert_eq!(verified(summary), Some(10));
        assert_eq!(verified("no summary"), None);
    }
}
