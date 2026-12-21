use loom::sync::Arc;
use loom::thread;

use super::log::kept::{Kept, record};
use super::log::{AtomicUsize, Ordering, SPINS, SpinLock};

const NOTE: &[u8] = b"adkos: boot log lost ";

fn kept_log() -> SpinLock<Option<Kept>> {
    SpinLock::new(Some(Kept::new(Vec::with_capacity(256))))
}

fn bytes(log: &SpinLock<Option<Kept>>) -> Vec<u8> {
    log.lock()
        .as_ref()
        .map_or_else(Vec::new, |kept| kept.bytes().to_vec())
}

/// A fault report on the CPU that holds the log, as when a write into it
/// faults, finds the lock taken by itself: it gives up after its tries
/// instead of waiting forever, and the next writer says what was lost.
#[test]
fn a_writer_that_holds_the_log_is_not_stuck() {
    loom::model(|| {
        let (log, lost) = (kept_log(), AtomicUsize::new(0));
        let held = log.lock();
        record(&log, &lost, b"panic\n", 2);
        drop(held);
        assert_eq!(lost.load(Ordering::Relaxed), 6);
        record(&log, &lost, b"next\n", 2);
        assert_eq!(bytes(&log), b"adkos: boot log lost 6 bytes here\nnext\n");
        assert_eq!(lost.load(Ordering::Relaxed), 0);
    });
}

/// How many bytes the lost-bytes notes in `kept` add up to.
fn noted(kept: &[u8]) -> usize {
    let text = String::from_utf8_lossy(kept);
    text.match_indices(std::str::from_utf8(NOTE).unwrap())
        .map(|(at, note)| {
            let digits = &text[at + note.len()..];
            let end = digits.find(' ').unwrap();
            digits[..end].parse::<usize>().unwrap()
        })
        .sum()
}

/// Two CPUs write at once, each trying the lock once: each line is kept
/// whole, counted as lost, or named in a note, and once a later writer gets
/// in nothing lost goes unsaid. The model must reach the lost path, so the
/// test cannot quietly stop covering it.
#[test]
fn racing_writers_keep_or_count_every_byte() {
    static LOST_RUNS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    loom::model(|| {
        let log = Arc::new(kept_log());
        let lost = Arc::new(AtomicUsize::new(0));
        let writer = {
            let (log, lost) = (Arc::clone(&log), Arc::clone(&lost));
            thread::spawn(move || record(&log, &lost, b"one\n", 1))
        };
        record(&log, &lost, b"two\n", 1);
        writer.join().unwrap();
        let missed = lost.load(Ordering::Relaxed);
        let kept = bytes(&log);
        let lines = [&b"one\n"[..], b"two\n"];
        let present = lines
            .iter()
            .filter(|line| kept.windows(line.len()).any(|window| window == **line))
            .count();
        let named = noted(&kept);
        if missed + named > 0 {
            LOST_RUNS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        assert_eq!(present * 4 + missed + named, 8, "a line went unaccounted");
        record(&log, &lost, b"end\n", 1);
        assert_eq!(noted(&bytes(&log)), missed + named);
        assert_eq!(lost.load(Ordering::Relaxed), 0);
    });
    assert!(LOST_RUNS.load(std::sync::atomic::Ordering::Relaxed) > 0);
}

/// A CPU that died holding the log: the first writer waits its tries, every
/// later one tries once, and all of it is counted.
#[test]
fn a_lock_that_stays_taken_is_waited_for_once() {
    loom::model(|| {
        let (log, lost) = (kept_log(), AtomicUsize::new(0));
        let _dead = log.try_lock().unwrap();
        SPINS.with(|spins| spins.set(0));
        record(&log, &lost, b"first\n", 8);
        assert_eq!(SPINS.with(std::cell::Cell::get), 8);
        record(&log, &lost, b"second\n", 8);
        record(&log, &lost, b"third\n", 8);
        assert_eq!(SPINS.with(std::cell::Cell::get), 10);
        assert_eq!(lost.load(Ordering::Relaxed), 19);
    });
}

/// A writer that stopped mid-line does not swallow the note.
#[test]
fn the_note_starts_on_a_line_of_its_own() {
    loom::model(|| {
        let (log, lost) = (kept_log(), AtomicUsize::new(0));
        record(&log, &lost, b"code=", 1);
        lost.store(3, Ordering::Relaxed);
        record(&log, &lost, b"0x0\n", 1);
        assert_eq!(
            bytes(&log),
            b"code=\nadkos: boot log lost 3 bytes here\n0x0\n"
        );
    });
}

/// A note that does not fit is cut short, never past the log's room.
#[test]
fn a_note_in_a_full_log_stays_inside_it() {
    loom::model(|| {
        let (log, lost) = (
            SpinLock::new(Some(Kept::new(Vec::with_capacity(10)))),
            AtomicUsize::new(5),
        );
        record(&log, &lost, b"line\n", 1);
        let kept = bytes(&log);
        assert_eq!(kept, b"adkos: boo");
    });
}

#[test]
fn numbers_are_written_in_decimal() {
    loom::model(|| {
        for (missed, line) in [(1, "1"), (10, "10"), (usize::MAX, "18446744073709551615")] {
            let (log, lost) = (kept_log(), AtomicUsize::new(missed));
            record(&log, &lost, b"", 1);
            let expected = format!("adkos: boot log lost {line} bytes here\n");
            assert_eq!(bytes(&log), expected.as_bytes());
        }
    });
}

/// The log never grows past the room it started with.
#[test]
fn the_log_stops_at_its_capacity() {
    loom::model(|| {
        let (log, lost) = (
            SpinLock::new(Some(Kept::new(Vec::with_capacity(8)))),
            AtomicUsize::new(0),
        );
        record(&log, &lost, b"0123456789", 1);
        let kept = bytes(&log);
        assert!(kept.len() <= 8 && kept.starts_with(b"01234567"));
    });
}
