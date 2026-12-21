//! What the night has left of disk and memory. A runner that runs out of
//! either is stopped without a word, so the night says what is free as each
//! stage starts, and again every minute while either is low: the lines
//! reach the log of the run before the runner goes.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::Duration;

const KIB_PER_GIB: u64 = 1024 * 1024;
/// Under this much free disk or memory, in KiB, the night is short of room.
const LOW_KIB: u64 = 2 * KIB_PER_GIB;
/// How often the watch looks.
const LOOK_EVERY: Duration = Duration::from_secs(10);
/// How long the watch keeps quiet after it has said that room is low.
const QUIET_AFTER_A_LINE: Duration = Duration::from_secs(60);

/// What is free, in KiB; `None` where the machine does not say.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Room {
    disk: Option<u64>,
    memory: Option<u64>,
}

/// One line on the disk left under `directory` and the memory left.
pub fn line(directory: &Path) -> String {
    describe(look(directory))
}

/// Starts a watch that, for the rest of the night, prints a line every
/// minute while the disk under `directory` or the memory is low.
pub fn watch(directory: PathBuf) {
    thread::spawn(move || {
        loop {
            let room = look(&directory);
            if is_low(room) {
                eprintln!("nightly: low on room: {}", describe(room));
                thread::sleep(QUIET_AFTER_A_LINE);
            } else {
                thread::sleep(LOOK_EVERY);
            }
        }
    });
}

fn look(directory: &Path) -> Room {
    let df = Command::new("df").arg("-Pk").arg(directory).output().ok();
    let meminfo = fs::read_to_string("/proc/meminfo").unwrap_or_default();
    Room {
        disk: df.and_then(|output| disk_available(&String::from_utf8_lossy(&output.stdout))),
        memory: memory_available(&meminfo),
    }
}

/// The available KiB in what `df -Pk` prints for one path: the fourth
/// column of the line after the header.
fn disk_available(df: &str) -> Option<u64> {
    df.lines().nth(1)?.split_whitespace().nth(3)?.parse().ok()
}

/// The `MemAvailable` KiB of `/proc/meminfo`.
fn memory_available(meminfo: &str) -> Option<u64> {
    super::field(meminfo, "MemAvailable")
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

fn is_low(room: Room) -> bool {
    [room.disk, room.memory]
        .into_iter()
        .flatten()
        .any(|free| free < LOW_KIB)
}

fn describe(room: Room) -> String {
    format!(
        "free disk {}, free memory {}",
        gibibytes(room.disk),
        gibibytes(room.memory)
    )
}

/// KiB as GiB with one decimal, or `unknown`.
fn gibibytes(kib: Option<u64>) -> String {
    kib.map_or_else(
        || "unknown".to_owned(),
        |kib| {
            let tenths = kib.saturating_mul(10) / KIB_PER_GIB;
            format!("{}.{} GiB", tenths / 10, tenths % 10)
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const DF: &str = "Filesystem     1024-blocks     Used Available Capacity Mounted on\n\
                      /dev/root         75085112 52428800  22639928      70% /\n";

    #[test]
    fn reads_the_available_column_of_df() {
        assert_eq!(disk_available(DF), Some(22_639_928));
        assert_eq!(disk_available("df: no such file\n"), None);
    }

    #[test]
    fn reads_the_available_memory_of_proc() {
        let meminfo = "MemTotal:       16000000 kB\nMemAvailable:    9437184 kB\n";
        assert_eq!(memory_available(meminfo), Some(9_437_184));
        assert_eq!(memory_available("MemTotal: 1 kB\n"), None);
    }

    #[test]
    fn writes_what_is_free_in_gibibytes() {
        let room = Room {
            disk: Some(22_639_928),
            memory: None,
        };
        assert_eq!(describe(room), "free disk 21.5 GiB, free memory unknown");
    }

    #[test]
    fn room_is_low_when_disk_or_memory_is_under_two_gibibytes() {
        let room = |disk, memory| Room { disk, memory };
        assert!(is_low(room(Some(LOW_KIB - 1), Some(LOW_KIB))));
        assert!(is_low(room(None, Some(0))));
        assert!(!is_low(room(Some(LOW_KIB), Some(LOW_KIB))));
        assert!(!is_low(room(None, None)));
    }
}
