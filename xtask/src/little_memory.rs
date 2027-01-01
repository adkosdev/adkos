//! How little memory the base needs: to start and ask for the disk's password, and once it
//! rests with the disk open.

use std::path::Path;

use crate::Result;
use crate::qemu::{Machine, Session};
use crate::scenarios::{
    Answer, LOCKED_PROMPT, LOW_MEMORY_OUTCOMES, SHELL_SAYS, first_of, of_build,
    opens_with_the_password, profile,
};

/// The memory, in MiB, with which each build (debug, release, KASAN) starts every service and
/// asks for the disk's password, on one CPU in QEMU with OVMF. Opening the disk takes more.
/// Measured: 72, 62 and 90 MiB.
const CONSOLE_MIB: [u32; 3] = [76, 64, 94];
/// The most memory, in MiB, that is not free once the disk is open and nothing runs, for each
/// build: what the firmware, the kernel and every service keep. Measured: 37, 28 and 79 MiB.
const REST_MIB: [u32; 3] = [40, 32, 84];
/// The memory of the machine that rests.
const RESTING_MACHINE_MIB: u32 = 256;

/// With [`CONSOLE_MIB`] of memory the machine asks for the disk's password and, when it is
/// typed right, says that it has no memory to open the disk and asks again.
pub fn asks_for_the_password_with_little_memory(esp: &Path) -> Result {
    let mib = of_build(CONSOLE_MIB, profile());
    let mut session = Machine::new(esp.to_path_buf()).memory(mib).boot()?;
    let first = first_of(&mut session, LOW_MEMORY_OUTCOMES)?;
    if !first.contains(LOCKED_PROMPT) {
        return Err(format!("with {mib} MiB the machine went on to {first:?}").into());
    }
    match opens_with_the_password(&mut session)? {
        Answer::NoMemory => {}
        answer => return Err(format!("with {mib} MiB the password gave {answer:?}").into()),
    }
    ends_well(&mut session)
}

/// With the disk open and nothing running, at most [`REST_MIB`] of memory are not free.
pub fn rests_in_little_memory(esp: &Path) -> Result {
    let most = of_build(REST_MIB, profile());
    let machine = Machine::new(esp.to_path_buf()).memory(RESTING_MACHINE_MIB);
    let mut session = machine.boot()?;
    session.expect(LOCKED_PROMPT)?;
    match opens_with_the_password(&mut session)? {
        Answer::Opened => {}
        answer => return Err(format!("the password gave {answer:?}").into()),
    }
    session.type_serial("get sys mem --json\r")?;
    let line = session.expect(&format!("{SHELL_SAYS}{{\"name\":\"mem\","))?;
    let free = free_kib(&line).ok_or_else(|| format!("unreadable memory line {line:?}"))?;
    let kept = (RESTING_MACHINE_MIB * 1024).saturating_sub(free);
    println!("memory kept at rest: {kept} KiB");
    if kept > most * 1024 {
        return Err(format!("{kept} KiB are not free at rest, more than {most} MiB").into());
    }
    ends_well(&mut session)
}

fn ends_well(session: &mut Session) -> Result {
    session.settle()?;
    session.reject("panic")?;
    session.reject("exception")
}

/// The free memory in `{"name":"mem","free":"KIB"}`.
fn free_kib(line: &str) -> Option<u32> {
    let (_, free) = line.split_once("\"free\":\"")?;
    free.split('"').next()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_free_memory_is_read_from_the_shells_line() {
        let line = r#"adkos: process 9 says {"name":"mem","free":"234288"}"#;
        assert_eq!(free_kib(line), Some(234_288));
        for wrong in ["", r#"{"name":"mem"}"#, r#""free":"x""#, r#""free":"-1""#] {
            assert_eq!(free_kib(wrong), None, "{wrong}");
        }
    }

    #[test]
    fn the_release_build_keeps_to_the_goals_of_the_base() {
        let [_, console, _] = CONSOLE_MIB;
        let [_, rest, _] = REST_MIB;
        assert!(console <= 64 && rest <= 32);
    }
}
