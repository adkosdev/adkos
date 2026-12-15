//! How long each Kani harness took, read from the terse output of a
//! parallel run. Runners differ in speed by twice or more, so a harness that
//! takes a fair share of the timeout on one runner can time out on a slower
//! one; it is reported on the run that made it slow, and refused once it
//! takes half the timeout, instead of failing later as an intermittent.

/// The per-harness timeout `cargo xtask verify` gives Kani, in seconds.
pub const TIMEOUT_SECONDS: u32 = 600;

/// A harness slower than this is reported as a warning.
const SLOW_SECONDS: f64 = TIMEOUT_SECONDS as f64 / 5.0;

/// A harness slower than this fails the run.
const TOO_SLOW_SECONDS: f64 = TIMEOUT_SECONDS as f64 / 2.0;

/// Each harness that finished and its verification time in seconds. Every
/// line of a parallel run starts with `Thread <n>: `, so a result belongs to
/// the harness that thread started last.
pub fn harness_times(log: &str) -> Vec<(String, f64)> {
    let mut started: Vec<(String, String)> = Vec::new();
    let mut finished = Vec::new();
    let mut lines = log.lines();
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
            let time = lines.by_ref().take(6).find_map(verification_seconds);
            let index = started.iter().position(|(each, _)| each == thread);
            if let (Some(time), Some(index)) = (time, index) {
                finished.push((started.remove(index).1, time));
            }
        }
    }
    finished
}

/// The warnings and the error for the harnesses in `times` that came close
/// to the timeout.
pub fn verdict(times: &[(String, f64)]) -> (Vec<String>, Option<String>) {
    let mut warnings = Vec::new();
    let mut too_slow = Vec::new();
    for (name, seconds) in times {
        if *seconds > TOO_SLOW_SECONDS {
            too_slow.push(format!("{name} ({seconds:.0} s)"));
        } else if *seconds > SLOW_SECONDS {
            warnings.push(format!(
                "Kani harness {name} took {seconds:.0} s, over a fifth of the {TIMEOUT_SECONDS} s timeout: a slower runner may time it out"
            ));
        }
    }
    let error = (!too_slow.is_empty()).then(|| {
        format!(
            "Kani harnesses over half of the {TIMEOUT_SECONDS} s timeout, which a slower runner would exceed: {}; make them cheaper",
            too_slow.join(", ")
        )
    });
    (warnings, error)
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
Thread 1: 
CBMC failed
VERIFICATION:- FAILED
CBMC timed out.
";

    #[test]
    fn each_result_belongs_to_the_harness_its_thread_started() {
        assert_eq!(
            harness_times(LOG),
            [("b::quick".to_owned(), 0.69), ("a::slow".to_owned(), 211.3)]
        );
    }

    #[test]
    fn slow_harnesses_warn_and_very_slow_ones_fail() {
        let times = [
            ("quick".to_owned(), 10.0),
            ("slow".to_owned(), 130.0),
            ("too_slow".to_owned(), 301.0),
        ];
        let (warnings, error) = verdict(&times);
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("slow took 130 s"));
        assert!(error.is_some_and(|error| error.contains("too_slow (301 s)")));
        assert_eq!(verdict(&times[..1]), (Vec::new(), None));
    }
}
