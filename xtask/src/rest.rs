//! How often an idle machine wakes, and whether it still wakes on time.

use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use crate::Result;
use crate::qemu::{Machine, Session};
use crate::scenarios::{
    Answer, LOCKED_PROMPT, SHELL_SAYS, no_panic_or_exception, opens_with_the_password,
};

/// How many times a second the CPUs of an idle machine may wake, all together.
const MOST_WAKES: u64 = 10;
/// How long the machine is watched, and how often until it settles.
const WINDOW: Duration = Duration::from_secs(10);
const WINDOWS: u32 = 4;
/// How many times `hello 2` runs, which keeps one CPU busy and then sleeps for some milliseconds.
/// Only on a CPU other than the one that ends the sleeps can it find that one at rest.
const RUNS: u32 = 12;
/// The most such a run may take on a busy host; a CPU that missed the end of the sleep would rest
/// for up to a minute.
const ON_TIME: Duration = Duration::from_secs(10);

/// With the disk open and nothing running, four CPUs wake at most [`MOST_WAKES`] times a second,
/// and a program that sleeps then still wakes on time.
pub fn rests_when_idle(esp: &Path) -> Result {
    let mut session = Machine::new(esp.to_path_buf()).cpus(4).boot()?;
    session.expect(LOCKED_PROMPT)?;
    match opens_with_the_password(&mut session)? {
        Answer::Opened => {}
        answer => return Err(format!("the password gave {answer:?}").into()),
    }
    settles(&mut session)?;
    for _ in 0..RUNS {
        let asked = Instant::now();
        session.type_serial("run hello 2\r")?;
        session.expect(&format!("{SHELL_SAYS}exited code=0"))?;
        let took = asked.elapsed();
        if took > ON_TIME {
            return Err(format!("a sleep of some milliseconds took {took:?}").into());
        }
    }
    no_panic_or_exception(&session)
}

/// Waits for a [`WINDOW`] with few enough wakes: the services may still work after the disk opens.
fn settles(session: &mut Session) -> Result {
    let most = MOST_WAKES * WINDOW.as_secs();
    let mut seen = Vec::new();
    for _ in 0..WINDOWS {
        let before = wakes(session)?;
        thread::sleep(WINDOW);
        let woke = wakes(session)?.saturating_sub(before);
        println!("idle machine woke {woke} times in {WINDOW:?}");
        if woke <= most {
            return Ok(());
        }
        seen.push(woke);
    }
    Err(format!("an idle machine woke {seen:?} times in windows of {WINDOW:?}").into())
}

fn wakes(session: &mut Session) -> Result<u64> {
    session.type_serial("get sys cpu --json\r")?;
    let line = session.expect(&format!("{SHELL_SAYS}{{\"name\":\"cpu\","))?;
    wakes_in(&line).ok_or_else(|| format!("unreadable cpu line {line:?}").into())
}

/// The count in `{"name":"cpu",...,"wakes":"N"}`.
fn wakes_in(line: &str) -> Option<u64> {
    let (_, wakes) = line.split_once("\"wakes\":\"")?;
    wakes.split('"').next()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_wakes_are_read_from_the_shells_line() {
        let line = r#"adkos: process 9 says {"name":"cpu","busy":"3","cpus":"2","wakes":"41"}"#;
        assert_eq!(wakes_in(line), Some(41));
        for wrong in ["", r#"{"name":"cpu"}"#, r#""wakes":"x""#] {
            assert_eq!(wakes_in(wrong), None, "{wrong}");
        }
    }
}
