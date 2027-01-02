//! A machine whose kernel refuses, once, one page or page table that programs take.

use std::fs;

use crate::Result;
use crate::build::COMMAND_LINE_PATH;
use crate::little_memory::{ends_cleanly, of_build, opens_or_falls_short};
use crate::qemu::{Machine, Session};
use crate::scenarios::{first_of, profile};

/// The most programs run, with those after one of them, or a service, is
/// refused the page.
const MOST_RUNS: usize = 12;
/// How many programs run after it.
const RUNS_AFTER: usize = 2;
/// What the kernel says each time a program or a service ends: how much memory
/// none holds, and whether it has refused the page.
const MEMORY: &str = "adkos: memory of no program=";
/// How the shell tells that a program ended or did not start.
const ENDED: &[&str] = &[
    "process 9 says exited code=",
    "process 9 says error: ",
    "process 9 says killed not-started",
];
/// The most memory, in KiB, that may not come back after a run, in a debug, a
/// release and a KASAN build: the page tables, and the shadow under KASAN, of
/// what the kernel's heap and stacks grow by.
const KEPT_KIB: [u32; 3] = [12, 12, 64];
/// The process of `users`, the one service that is never started again.
const USERS: u32 = 18;
/// The first process that the shell starts; those before it are services.
const FIRST_PROGRAM: u32 = 100;

/// Boots a machine whose kernel refuses the page or page table of this
/// `number` that programs take. A service that could not start is started
/// again, and the disk opens, or one that was running ended for lack of
/// memory and the boot ends as on a machine with little of it. Programs run
/// until the page is refused and a few more: at most one fails, and it gives
/// back what it took.
pub fn survives(machine: Machine, number: u64) -> Result {
    let option = format!("refuse-frame={number}\n");
    fs::write(machine.esp().join(COMMAND_LINE_PATH), option)?;
    let Some(mut session) = opens_or_falls_short(machine, true)? else {
        return Ok(());
    };
    let (mut failed, mut left) = (0, None);
    let mut free = Vec::new();
    while left != Some(0) {
        if free.len() == MOST_RUNS {
            return Err(format!("the page was not refused in time for {MOST_RUNS} runs").into());
        }
        failed += usize::from(!runs(&mut session)?);
        let line = session.saw_all(MEMORY).last().ok_or("no memory line")?;
        let (kib, refused) = free_memory(line).ok_or_else(|| format!("unreadable: {line:?}"))?;
        free.push(kib);
        left = match left {
            Some(runs) => Some(runs - 1),
            None => refused.then_some(RUNS_AFTER),
        };
    }
    if failed > 1 {
        return Err(format!("one refused page failed {failed} programs").into());
    }
    let kept = of_build(KEPT_KIB, profile());
    if free.windows(2).any(|pair| pair[1] + kept < pair[0]) {
        return Err(format!("memory was not given back, KiB free: {free:?}").into());
    }
    starts_every_service(&session)?;
    let restarts: Vec<_> = session.saw_all(" restarted ").map(String::as_str).collect();
    crash_once(&restarts)?;
    ends_cleanly(&mut session)
}

/// Every service that could not start was started again.
fn starts_every_service(session: &Session) -> Result {
    for line in session.saw_all(" not started") {
        if let Some(id) = service_not_started(line)
            && session
                .saw(&format!("adkos: process {id} restarted "))
                .is_none()
        {
            return Err(format!("service {id} was never started again: {line:?}").into());
        }
    }
    Ok(())
}

/// At most one service had to start again, as `restarts` tell.
fn crash_once(restarts: &[&str]) -> Result {
    let starts = restarts.iter().filter(|line| line.contains(" of 3"));
    if starts.count() > 1 {
        return Err(format!("one refused page crashed {restarts:?}").into());
    }
    Ok(())
}

/// The service that `line` says did not start, other than `users`.
fn service_not_started(line: &str) -> Option<u32> {
    let (_, process) = line.split_once("adkos: process ")?;
    let id = process.strip_suffix(" not started")?.parse().ok()?;
    (id < FIRST_PROGRAM && id != USERS).then_some(id)
}

/// Runs a program, and returns whether it ended well.
fn runs(session: &mut Session) -> Result<bool> {
    session.type_serial("run hello\r")?;
    session.expect("process 9 says > run hello")?;
    Ok(first_of(session, ENDED)?.contains("exited code=0"))
}

/// The memory, in KiB, and whether the page was refused, in a line of
/// [`MEMORY`].
fn free_memory(line: &str) -> Option<(u32, bool)> {
    let (_, rest) = line.split_once(MEMORY)?;
    let (kib, refused) = rest.trim_end().split_once(" KiB refused=")?;
    Some((kib.parse().ok()?, refused.parse().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_memory_line_is_read_whole() {
        let line = |rest| format!("{MEMORY}{rest}");
        let read = |rest| free_memory(&line(rest));
        assert_eq!(read("224804 KiB refused=true"), Some((224_804, true)));
        assert_eq!(read("7 KiB refused=false"), Some((7, false)));
        for wrong in ["", "x KiB refused=true", "7 KiB refused=", "7 KiB"] {
            assert_eq!(read(wrong), None, "{wrong}");
        }
    }

    #[test]
    fn one_refused_page_crashes_one_service_once() {
        let [files, again, net] = [(14, 1), (14, 2), (15, 1)]
            .map(|(id, times)| format!("adkos: process {id} restarted {times} of 3"));
        assert!(crash_once(&[]).is_ok());
        assert!(crash_once(&[&files]).is_ok());
        assert!(crash_once(&[&files, &again]).is_err());
        assert!(crash_once(&[&files, &net]).is_err());
    }

    #[test]
    fn only_a_service_that_may_start_again_must() {
        assert_eq!(service_not_started("adkos: process 9 not started"), Some(9));
        for other in [
            "adkos: process 18 not started",
            "adkos: process 100 not started",
            "adkos: process 9 says killed not-started",
            "adkos: process 9 says tpm not started",
        ] {
            assert_eq!(service_not_started(other), None, "{other}");
        }
    }
}
