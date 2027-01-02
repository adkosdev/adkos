//! How little memory the base needs: to start and ask for the disk's password, to open the disk, and
//! once it rests with the disk open. With less, a boot ends in one of the ways that say that memory lacks.

use std::path::Path;

use crate::Result;
use crate::build::Profile;
use crate::qemu::{DISK_PASSWORD, Machine, Session};
use crate::scenarios::{
    LOCKED_PROMPT, MOUNTED, SHELL_SAYS, answers_a_command, first_of, no_panic_or_exception, profile,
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
/// How many times [`opens_or_lacks_memory`] types the right password: one
/// past the three wrong attempts in a row that need no wait, so that an
/// attempt without memory counted as a wrong one makes the last one wait.
const LOW_MEMORY_ATTEMPTS: usize = 4;
/// What `users` says when it had no memory to stretch the typed secret.
const NO_MEMORY_FOR_THE_SECRET: &str =
    "adkos: process 18 says users had no memory to check the secret";
/// What `users` says when `files` crashed as it opened the disk.
const FILES_STARTED_AGAIN: &str =
    "adkos: process 18 says users waits for the disk's secret again: files started again";
/// What the kernel says each time that it starts `files` again.
const FILES_STARTS: &str = "adkos: process 14 restarted ";
/// What the shell says when `files` ended.
const NO_STORAGE: &str = "error: no storage: the files service has ended";
/// The last line the loader writes before it returns to the firmware.
const LOADER_STOPPED: &str = "adkos-boot: stopped";
/// What the kernel writes before it stops when the memory left for the
/// services cannot start one of them.
const KERNEL_STOPPED_FOR_MEMORY: &str = "adkos: stopped: not enough memory: ";
/// What the shell says when `users` ended before it could answer, as when
/// its share of the memory ran out as it began.
const USERS_UNREACHABLE: &str =
    "adkos: process 9 says error: the users service could not be reached";
/// What `users` says when `files` serves no volume, as when it or the driver
/// of the volume's disk ran out of memory.
const USERS_WITHOUT_STORAGE: &str = "says users unavailable reason=no storage";
/// How the driver of the volume's disk, without the memory it needs, says
/// why it ends.
const DISK_DRIVER_OUT_OF_MEMORY: &str = "says nvme failed at memory: NoMemory";
/// What the kernel says when `files` asks for more than its share of the
/// memory: without it `files` ends as it begins, before it serves the volume.
const FILES_OUT_OF_MEMORY: &str = "adkos: audit process 14 exceeded its memory budget";
/// How every line of `files` begins.
const FILES_SAY: &str = "adkos: process 14 says files ";
/// What `files` says when it had no memory to open the channel to a disk, instead
/// of that the disk holds nothing.
const FILES_LACK_MEMORY: &str = "adkos: process 14 says files failed at memory: NoMemory";
/// What `files` says before it looks at the disks when the time service, which
/// may lack memory too, did not answer.
const FILES_WITHOUT_TIME: &str = "files was not told the time, so no date is right until it is";
/// What `files` says when no disk it could look at holds a file system.
const FILES_FOUND_NOTHING: &str = "files found no file system";
/// The least memory, in MiB, on which each build opens the disk on the
/// first right password and the shell answers, on one CPU in QEMU with
/// OVMF: debug, release and KASAN. Each is [`LEAST_MEMORY_HEADROOM_MIB`]
/// above what was measured (142, 133 and 175 MiB). Stretching a disk
/// password takes 64 MiB, which `users` gets where it is at most four fifths of
/// the memory the services share.
const LEAST_MEMORY_MIB: [u32; 3] = [146, 137, 179];
/// How far above the measured least [`LEAST_MEMORY_MIB`] is declared.
const LEAST_MEMORY_HEADROOM_MIB: u32 = 4;
/// How much of that headroom must be left everywhere but in the merge
/// queue. What a boot needs changes by about 1 MiB from one to the next and
/// grows with the programs, so the change that uses the headroom up fails
/// on its own, before the queue fails at random for the others.
const LEAST_MEMORY_SPARE_MIB: u32 = 2;
/// Sizes around the one, about 90 MiB, where the shares of a KASAN build,
/// whose shadow takes about 11.5 MiB, begin to be enough to start every
/// service, though not to open the disk.
const KASAN_STARTS_MIB: [u32; 2] = [89, 92];

/// The least memory on which `profile` opens the disk and answers.
const fn least_memory_mib(profile: Profile) -> u32 {
    of_build(LEAST_MEMORY_MIB, profile)
}

/// The value for `profile` of a list for the debug, release and KASAN builds.
pub const fn of_build([debug, release, kasan]: [u32; 3], profile: Profile) -> u32 {
    match profile {
        Profile::Debug => debug,
        Profile::Release => release,
        Profile::Kasan => kasan,
    }
}

/// Whether a machine of `mib` may stop for lack of memory for its services,
/// or lose `users` as it begins, in `profile`: only below its least memory.
const fn may_fall_short(profile: Profile, mib: u32) -> bool {
    mib < least_memory_mib(profile)
}

/// The memory sizes below its least that a boot of `profile` must fail
/// cleanly on: one MiB below what was measured, and under KASAN where the
/// services begin to start.
fn below_the_least(profile: Profile) -> Vec<u32> {
    let measured = least_memory_mib(profile).saturating_sub(LEAST_MEMORY_HEADROOM_MIB);
    let mut sizes = Vec::from([measured.saturating_sub(1)]);
    if profile == Profile::Kasan {
        sizes.extend(KASAN_STARTS_MIB);
    }
    sizes
}

/// Where a machine with the least memory of `profile` boots: at it in the
/// merge queue, and [`LEAST_MEMORY_SPARE_MIB`] below it anywhere else.
const fn least_memory_booted(profile: Profile, in_merge_queue: bool) -> u32 {
    let least = least_memory_mib(profile);
    if in_merge_queue {
        least
    } else {
        least.saturating_sub(LEAST_MEMORY_SPARE_MIB)
    }
}

/// With the least memory its build needs, less what must be spare of it,
/// the disk opens on the first right password and the shell answers.
pub fn opens_the_disk_with_the_least_memory(esp: &Path) -> Result {
    let mib = least_memory_booted(profile(), crate::in_merge_queue());
    opens_the_disk_with(esp, mib).map_err(|error| {
        format!("{error}; if the programs grew, measure again what LEAST_MEMORY_MIB declares")
            .into()
    })
}

/// With `mib` of memory the disk opens on the first right password and the
/// shell answers.
fn opens_the_disk_with(esp: &Path, mib: u32) -> Result {
    let mut session = Machine::new(esp.to_path_buf()).memory(mib).boot()?;
    let first = first_of(&mut session, LOW_MEMORY_OUTCOMES)?;
    if first.contains(USERS_WITHOUT_STORAGE) {
        has_no_disk(&mut session, false).map_err(|error| format!("with {mib} MiB: {error}"))?;
    }
    if !first.contains(LOCKED_PROMPT) {
        return Err(format!("with {mib} MiB the machine went on to {first:?}").into());
    }
    match opens_with_the_password(&mut session)? {
        Answer::Opened => {}
        Answer::NoMemory => {
            return Err(format!("with {mib} MiB `users` lacks memory to open the disk").into());
        }
        Answer::UsersEnded => {
            return Err(format!("with {mib} MiB `users` ended before it opened the disk").into());
        }
        Answer::FilesStartedAgain | Answer::FilesEnded => {
            return Err(format!("with {mib} MiB `files` crashed as it opened the disk").into());
        }
    }
    if answers_a_command(&mut session)?.is_none_or(|listed| listed == 0) {
        return Err(format!("with {mib} MiB the shell does not list what the disk holds").into());
    }
    session.settle()?;
    no_panic_or_exception(&session)
}

/// Below the least memory its build needs, every boot fails cleanly or
/// still works: the loader or the kernel stops and says why, or the disk
/// stays closed and the shell says so, and nothing hangs.
pub fn lacks_memory_cleanly_below_the_least(esp: &Path) -> Result {
    for mib in below_the_least(profile()) {
        opens_or_lacks_memory(Machine::new(esp.to_path_buf()).memory(mib))
            .map_err(|error| format!("with {mib} MiB: {error}"))?;
    }
    Ok(())
}

/// The lines that end a low-memory boot's wait for the disk's prompt.
pub const LOW_MEMORY_OUTCOMES: &[&str] = &[
    LOCKED_PROMPT,
    LOADER_STOPPED,
    KERNEL_STOPPED_FOR_MEMORY,
    USERS_UNREACHABLE,
    USERS_WITHOUT_STORAGE,
];

/// Boots a machine with less memory than the system is built for. Either the
/// loader stops with an error of its own, or, where [`may_fall_short`], the kernel stops and says which service the memory
/// left cannot start, or the shell says `users` cannot be reached and the
/// disk stays closed, or the disk's driver or `files` had no memory and
/// `users` says that it has no storage, or the shell asks for the disk's password: then,
/// typed right up to [`LOW_MEMORY_ATTEMPTS`] times, it either opens the
/// disk and the shell answers a command, or `users` says each time that it
/// had no memory, which counts as no attempt, and the shell says the disk
/// is unavailable and asks again, or, where [`may_fall_short`], `users`
/// ends and the shell says the disk stays closed. It is never taken for a
/// wrong password, never makes the next attempt wait, and nothing panics
/// or faults.
pub fn opens_or_lacks_memory(machine: Machine) -> Result {
    let short_allowed = may_fall_short(profile(), machine.memory_mib());
    match opens_or_falls_short(machine, short_allowed)? {
        Some(mut session) => ends_cleanly(&mut session),
        None => Ok(()),
    }
}

/// As [`opens_or_lacks_memory`], without settling once the disk is open, with
/// `short_allowed` in place of [`may_fall_short`]; the session if it opened.
pub fn opens_or_falls_short(machine: Machine, short_allowed: bool) -> Result<Option<Session>> {
    let mut session = machine.boot()?;
    let first = first_of(&mut session, LOW_MEMORY_OUTCOMES)?;
    if first.contains(LOADER_STOPPED) {
        session
            .saw("adkos-boot: error: ")
            .ok_or("the loader stopped without an error")?;
        return Ok(None);
    }
    if first.contains(KERNEL_STOPPED_FOR_MEMORY) {
        if !short_allowed {
            return Err(format!("the kernel stopped with enough memory: {first:?}").into());
        }
        session.settle()?;
        session.reject("adkos: drivers started")?;
        return no_panic_or_exception(&session).map(|()| None);
    }
    if first.contains(USERS_UNREACHABLE) {
        return stays_closed(&mut session, short_allowed).map(|()| None);
    }
    if first.contains(USERS_WITHOUT_STORAGE) {
        return has_no_disk(&mut session, short_allowed).map(|()| None);
    }
    for _ in 0..LOW_MEMORY_ATTEMPTS {
        match opens_with_the_password(&mut session)? {
            Answer::Opened => {
                if answers_a_command(&mut session)? == Some(0) {
                    return Err("the shell lists nothing of what the disk holds".into());
                }
                return Ok(Some(session));
            }
            Answer::NoMemory => {}
            Answer::FilesStartedAgain if short_allowed => {}
            Answer::UsersEnded => return stays_closed(&mut session, short_allowed).map(|()| None),
            Answer::FilesEnded if short_allowed => {
                session.sees(&format!("{SHELL_SAYS}shell ready"))?;
                return ends_cleanly(&mut session).map(|()| None);
            }
            Answer::FilesStartedAgain | Answer::FilesEnded => {
                return Err("files crashed with enough memory".into());
            }
        }
    }
    ends_cleanly(&mut session).map(|()| None)
}

/// The machine settles, after no right password was taken for a wrong one and
/// nothing panicked or faulted.
pub fn ends_cleanly(session: &mut Session) -> Result {
    session.settle()?;
    session.reject("error: wrong password")?;
    session.reject("error: too many attempts")?;
    no_panic_or_exception(session)
}

/// After the shell said it cannot reach `users`, which only a machine
/// short of memory may: the shell says the disk stays closed, and nothing
/// panics or faults.
fn stays_closed(session: &mut Session, short_allowed: bool) -> Result {
    if !short_allowed {
        return Err("users ended with enough memory".into());
    }
    session.sees(&format!("{SHELL_SAYS}the disk stays closed"))?;
    session.settle()?;
    no_panic_or_exception(session)
}

/// After `users` said it has no storage, which only a machine short of
/// memory may: the disk's driver said it had no memory, or `files` said so or
/// went past its share and gave no other reason, the shell still starts, and
/// nothing panics or faults.
fn has_no_disk(session: &mut Session, short_allowed: bool) -> Result {
    let cause = session
        .saw(DISK_DRIVER_OUT_OF_MEMORY)
        .or_else(|| session.saw(FILES_OUT_OF_MEMORY))
        .or_else(|| session.saw(FILES_LACK_MEMORY))
        .ok_or("users has no storage, and neither the disk's driver nor files lacked memory")?;
    if !short_allowed {
        return Err(format!(
            "the volume was not served on a machine with enough memory: {cause:?}"
        )
        .into());
    }
    session.sees(&format!("{SHELL_SAYS}shell ready"))?;
    session.settle()?;
    let driver_ended = session.saw(DISK_DRIVER_OUT_OF_MEMORY).is_some();
    let mut said = session.saw_all(FILES_SAY);
    if let Some(line) = said.find(|line| goes_on(line, driver_ended)) {
        return Err(format!("memory ran out, and files went on to {line:?}").into());
    }
    no_panic_or_exception(session)
}

/// Whether `line` shows that `files` went on without the volume: it says
/// anything but that it lacks memory, that it was not told the time or, once
/// the disk's driver ended for lack of memory, that it found no disk to serve.
fn goes_on(line: &str, driver_ended: bool) -> bool {
    let without_disk = driver_ended && line.contains(FILES_FOUND_NOTHING);
    let without_memory = line.contains(FILES_LACK_MEMORY) || line.contains(FILES_WITHOUT_TIME);
    !(without_disk || without_memory)
}

/// How the shell answered the right password on a machine low on memory.
#[derive(Debug, PartialEq, Eq)]
pub enum Answer {
    /// The disk is mounted and the shell ready.
    Opened,
    /// `users` had no memory for it, and the shell said so and asked again.
    NoMemory,
    /// `files` crashed as it opened the disk, and the shell asked again.
    FilesStartedAgain,
    /// `files` crashed, and ended or crashed until it is not started again, and the
    /// shell said that there is no storage.
    FilesEnded,
    /// `users` ended, and the shell said it cannot reach it.
    UsersEnded,
}

/// Types [`DISK_PASSWORD`] at the locked disk's prompt and reads how the
/// shell answered; any answer but those of [`Answer`] fails.
pub fn opens_with_the_password(session: &mut Session) -> Result<Answer> {
    session.type_serial(&format!("{DISK_PASSWORD}\r"))?;
    let shell_error = format!("{SHELL_SAYS}error: ");
    let answer = first_of(
        session,
        &[
            MOUNTED,
            NO_MEMORY_FOR_THE_SECRET,
            FILES_STARTED_AGAIN,
            USERS_UNREACHABLE,
            shell_error.as_str(),
        ],
    )?;
    if answer.contains(MOUNTED) {
        session.sees(&format!("{SHELL_SAYS}shell ready"))?;
        return Ok(Answer::Opened);
    }
    if answer.contains(USERS_UNREACHABLE) {
        return Ok(Answer::UsersEnded);
    }
    if answer.contains(NO_STORAGE) && session.saw(FILES_STARTS).is_some() {
        return Ok(Answer::FilesEnded);
    }
    let started_again = answer.contains(FILES_STARTED_AGAIN);
    if !started_again && !answer.contains(NO_MEMORY_FOR_THE_SECRET) {
        return Err(format!("the right password was answered with {answer:?}").into());
    }
    let refused = session.expect(SHELL_SAYS)?;
    if !refused.trim_end().ends_with("says error: unavailable") {
        return Err(format!("the shell answered a lack of memory with {refused:?}").into());
    }
    session.expect(LOCKED_PROMPT)?;
    Ok(if started_again {
        Answer::FilesStartedAgain
    } else {
        Answer::NoMemory
    })
}

/// With [`CONSOLE_MIB`] of memory the machine asks for the disk's password and, when it is
/// typed right, says that it has no memory to open the disk and asks again.
pub fn asks_for_the_password_with_little_memory(esp: &Path) -> Result {
    let mib = of_build(CONSOLE_MIB, profile());
    let mut session = Machine::new(esp.to_path_buf()).memory(mib).boot()?;
    let first = first_of(&mut session, LOW_MEMORY_OUTCOMES)?;
    if !first.contains(LOCKED_PROMPT) {
        return Err(format!("with {mib} MiB the machine went on to {first:?}; if the programs grew, CONSOLE_MIB is too little").into());
    }
    match opens_with_the_password(&mut session)? {
        Answer::NoMemory => {}
        answer => return Err(format!("with {mib} MiB the password gave {answer:?}").into()),
    }
    session.settle()?;
    no_panic_or_exception(&session)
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
    session.settle()?;
    no_panic_or_exception(&session)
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

    #[test]
    fn files_without_memory_says_nothing_of_a_disk() {
        const FILES: &str = include_str!("../../user/src/bin/files.rs");
        for line in [FILES_WITHOUT_TIME, FILES_FOUND_NOTHING] {
            assert!(FILES.contains(line));
        }
        for driver_ended in [false, true] {
            assert!(!goes_on(FILES_LACK_MEMORY, driver_ended));
            assert!(!goes_on(FILES_WITHOUT_TIME, driver_ended));
            assert!(goes_on(MOUNTED, driver_ended));
            assert_eq!(goes_on(FILES_FOUND_NOTHING, driver_ended), !driver_ended);
        }
    }

    #[test]
    fn each_build_falls_short_only_below_its_least_memory() {
        let builds = [Profile::Debug, Profile::Release, Profile::Kasan];
        for (profile, least) in builds.into_iter().zip(LEAST_MEMORY_MIB) {
            assert_eq!(least_memory_mib(profile), least);
            assert!(may_fall_short(profile, least - 1));
            assert!(!may_fall_short(profile, least));
            assert!(may_fall_short(profile, 0));
            assert!(!may_fall_short(profile, u32::MAX));
            assert!(
                below_the_least(profile)
                    .iter()
                    .all(|&mib| may_fall_short(profile, mib))
            );
        }
        assert_eq!(below_the_least(Profile::Kasan), [174, 89, 92]);
        assert_eq!(below_the_least(Profile::Release), [132]);
        assert_eq!(below_the_least(Profile::Debug), [141]);
    }

    #[test]
    fn only_the_merge_queue_may_use_all_of_the_memory_headroom() {
        for profile in [Profile::Debug, Profile::Release, Profile::Kasan] {
            let least = least_memory_mib(profile);
            assert_eq!(least_memory_booted(profile, true), least);
            let booted = least_memory_booted(profile, false);
            assert_eq!(booted, least - LEAST_MEMORY_SPARE_MIB);
            assert!(booted > least - LEAST_MEMORY_HEADROOM_MIB);
        }
    }
}
