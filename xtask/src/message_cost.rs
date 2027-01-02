//! How many instructions a message and its answer take, between two programs on one CPU. Times on
//! real machines show what that costs, but only now and then, and never in CI, whose hosts differ;
//! the count is the same everywhere, so a change that adds work to every call fails here.

use std::fs;
use std::path::Path;

use crate::Result;
use crate::build::{COMMAND_LINE_PATH, Profile};
use crate::qemu::Machine;
use crate::scenarios::profile;

/// The most instructions from before `ping` sends until it has read the answer of `pong`, in 99 of
/// each 100 tries of the release build: the rest meet a tick of the clock. Measured: 26,776. A
/// change that needs more raises it and says why.
const MOST_INSTRUCTIONS: u64 = 27_000;
/// How the line starts in which `ping` says its times, whose unit is then an instruction.
const TIMES: &str = "says ping rtt-ns=";
const MOST_TRIES: &str = ",p99:";

/// A message and its answer take no more than [`MOST_INSTRUCTIONS`]. Only the release build is
/// counted, as no other runs on a machine whose speed matters.
pub fn answers_a_message_in_few_instructions(esp: &Path) -> Result {
    if profile() != Profile::Release {
        println!("only the release build is counted");
        return Ok(());
    }
    fs::write(esp.join(COMMAND_LINE_PATH), "selftest\n")?;
    let mut session = Machine::new(esp.to_path_buf())
        .option("-cpu", "qemu64,+rdrand")
        .counted()
        .boot()?;
    let line = session.expect(TIMES)?;
    let taken = most_tries(&line).ok_or_else(|| format!("no time in {line}"))?;
    println!("a message and its answer take {taken} instructions");
    if taken > MOST_INSTRUCTIONS {
        return Err(format!(
            "a message and its answer take {taken} instructions, over {MOST_INSTRUCTIONS}"
        )
        .into());
    }
    Ok(())
}

/// What 99 of each 100 waited round trips took at most, from the line of `ping`.
fn most_tries(line: &str) -> Option<u64> {
    let (_, times) = line.split_once(TIMES)?;
    let (_, most) = times.split_once(MOST_TRIES)?;
    most.split(',').next()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_waited_round_trips_and_not_the_busy_ones() {
        let line = "adkos: process 5 says ping rtt-ns=min:25300,avg:25302,p90:25304,max:25310,\
                    near:10/10,p99:25583,slow:0.7% entries=3.00 busy-rtt-ns=min:1,p99:3,slow:0.0%";
        assert_eq!(most_tries(line), Some(25583));
        assert_eq!(most_tries("says ping got 3 pongs"), None);
        assert_eq!(most_tries("says ping rtt-ns=min:1"), None);
    }
}
