//! The long test of a `selftest` boot: the user-mode and stress checks over
//! and over for the minutes the `long=<minutes>` option gives, with programs
//! killed and started again and the programs' share of the memory taken, and
//! whether any memory is lost.
//!
//! Attack: none, runs the kernel's own checks again and counts free frames

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use adkos_bootinfo::PAGE_SIZE;

use crate::{Platform, UserCheckError, check_user, stress};

/// The most minutes a long test may run: three days.
pub(crate) const MOST_MINUTES: u64 = 3 * 24 * 60;

/// How many times longer than at boot one check of a round may take, since
/// its programs take and clear all the memory they may have.
const ROUND_PATIENCE: u64 = 6;

/// The parts the rounds are split into to judge the kernel's heap, which
/// never shrinks: it grows in the first while it warms up and now and then
/// later, but only a heap that leaks grows in every part after it.
const PARTS: u64 = 6;

/// How many times a round waits for an interrupt at most, for the memory of
/// its programs to come back.
const SETTLING: u32 = 100;

#[derive(Debug)]
#[expect(dead_code, reason = "the fields are only shown through Debug")]
pub(crate) enum SoakError {
    Failed { round: u64, error: UserCheckError },
    LeakedPages { round: u64, pages: u64 },
    HeapKeepsGrowing { rounds: u64, bytes: usize },
}

/// The minutes the boot option `option` asks the long test to run, when it
/// is `long=` and a number from 1 to [`MOST_MINUTES`].
pub(crate) fn minutes(option: &str) -> Option<u64> {
    let minutes = option.strip_prefix("long=")?.parse().ok()?;
    (1..=MOST_MINUTES).contains(&minutes).then_some(minutes)
}

/// The free pages and the size of the kernel's heap after each round.
struct Watch {
    /// The most pages free since the heap last grew.
    free: u64,
    heap: usize,
    /// The rounds in which the heap grew.
    grown: Vec<u64>,
}

impl Watch {
    fn start(platform: &impl Platform) -> Self {
        Self {
            free: platform.free_frames().total(),
            heap: platform.heap_mapped(),
            grown: Vec::new(),
        }
    }

    /// Notes what `round` left and returns how many pages it lost. When the
    /// heap grew it took pages, at most [`most_taken`], and later rounds are
    /// compared with what this one left.
    fn lost(&mut self, round: u64, free: u64, heap: usize) -> u64 {
        if heap != self.heap {
            let left = self
                .free
                .saturating_sub(most_taken(heap.abs_diff(self.heap)));
            self.heap = heap;
            self.free = left.max(free);
            self.grown.push(round);
        }
        self.free = self.free.max(free);
        self.free.saturating_sub(free)
    }

    /// Whether the heap grew in every part of the `rounds` but the first.
    fn keeps_growing(&self, rounds: u64) -> bool {
        (1..PARTS).all(|part| {
            self.grown.iter().any(|round| {
                let before = round.saturating_sub(1).saturating_mul(PARTS);
                before.checked_div(rounds) == Some(part)
            })
        })
    }
}

/// The most pages the heap takes to grow by `bytes`: their own, as many
/// again for the KASAN shadow and alignment, and the page tables of both.
const fn most_taken(bytes: usize) -> u64 {
    const TABLES: u64 = 16;
    (bytes as u64 / PAGE_SIZE)
        .saturating_mul(2)
        .saturating_add(TABLES)
}

/// Runs the checks for `minutes`, and at least [`PARTS`] rounds of them, each
/// check within six times `timeout` ticks, and returns what the check's line
/// says of them. The boot log keeps none of the lines the rounds write, which
/// would fill it.
pub(crate) fn check(
    platform: &mut impl Platform,
    initrd: &'static [u8],
    timeout: u64,
    minutes: u64,
) -> Result<String, SoakError> {
    platform.keep_log(false);
    let rounds = run(platform, initrd, timeout, minutes.saturating_mul(60_000));
    platform.keep_log(true);
    rounds.map(|(rounds, grown)| line(minutes, rounds, grown))
}

/// What the check's line says when `rounds` passed and the kernel's heap grew
/// by `grown` bytes.
fn line(minutes: u64, rounds: u64, grown: usize) -> String {
    let grown = grown / 1024;
    format!("minutes={minutes} rounds={rounds} heap-grown={grown} KiB")
}

/// The rounds run and the bytes the kernel's heap grew by.
fn run(
    platform: &mut impl Platform,
    initrd: &'static [u8],
    timeout: u64,
    duration: u64,
) -> Result<(u64, usize), SoakError> {
    let timeout = timeout.saturating_mul(ROUND_PATIENCE);
    let start = platform.milliseconds();
    let mut watch = Watch::start(platform);
    let heap = watch.heap;
    let mut rounds = 0_u64;
    while rounds < PARTS || platform.milliseconds().saturating_sub(start) < duration {
        rounds = rounds.saturating_add(1);
        check_user(platform, initrd, timeout, 0)
            .and_then(|_| stress::check(platform, initrd, timeout, true))
            .map_err(|error| SoakError::Failed {
                round: rounds,
                error,
            })?;
        let pages = settle(platform, &mut watch, rounds);
        if pages > 0 {
            return Err(SoakError::LeakedPages {
                round: rounds,
                pages,
            });
        }
    }
    if watch.keeps_growing(rounds) {
        let bytes = watch.heap;
        return Err(SoakError::HeapKeepsGrowing { rounds, bytes });
    }
    Ok((rounds, watch.heap.saturating_sub(heap)))
}

/// The pages still lost after `round` once its programs had time to give
/// theirs back.
fn settle(platform: &mut impl Platform, watch: &mut Watch, round: u64) -> u64 {
    let mut pages = 0;
    for _ in 0..SETTLING {
        platform.wait_for_interrupt();
        let heap = platform.heap_mapped();
        pages = watch.lost(round, platform.free_frames().total(), heap);
        if pages == 0 {
            break;
        }
    }
    pages
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_number_of_minutes_up_to_three_days_asks_for_the_long_test() {
        assert_eq!(minutes("long=1"), Some(1));
        assert_eq!(minutes("long=4320"), Some(MOST_MINUTES));
        let refused = [
            "long",
            "long=",
            "long=0",
            "long=4321",
            "long=-1",
            "long=1h",
            "long=99999999999999999999999",
            "selftest",
        ];
        for option in refused {
            assert_eq!(minutes(option), None, "{option}");
        }
    }

    #[test]
    fn the_line_gives_the_heaps_growth_in_kib() {
        let shown = line(2, 30, 12 * 1024 + 5);
        assert_eq!(shown, "minutes=2 rounds=30 heap-grown=12 KiB");
    }

    fn watch(free: u64, heap: usize) -> Watch {
        Watch {
            free,
            heap,
            grown: Vec::new(),
        }
    }

    #[test]
    fn a_page_lost_while_the_heap_stays_is_a_leak_and_one_the_heap_took_is_not() {
        let mut watch = watch(100, 8);
        assert_eq!(watch.lost(1, 90, 4104), 0);
        assert_eq!(watch.lost(2, 90, 4104), 0);
        assert_eq!(watch.lost(3, 89, 4104), 1);
        assert_eq!(watch.lost(3, 92, 4104), 0);
        assert_eq!(watch.lost(4, 90, 4104), 2);
        assert_eq!(watch.lost(5, 30, 8200), 44, "the heap took 18 at most");
        assert_eq!(watch.lost(6, 30, 8200), 44);
        assert_eq!(watch.grown, [1, 5]);
    }

    #[test]
    fn only_a_heap_that_grows_in_every_part_after_the_first_leaks() {
        let grows = |grown: &[u64], rounds| {
            let mut watch = watch(0, 0);
            watch.grown = grown.to_vec();
            watch.keeps_growing(rounds)
        };
        assert!(!grows(&[], 6));
        assert!(!grows(&[1, 2, 3, 4], 60));
        assert!(!grows(&[1, 11, 21, 31, 41], 60));
        assert!(grows(&[11, 21, 31, 41, 60], 60));
        assert!(!grows(&[10, 21, 31, 41, 60], 60));
        assert!(grows(&[2, 3, 4, 5, 6], 6));
    }
}
