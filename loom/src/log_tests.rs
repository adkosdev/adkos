use loom::sync::Arc;
use loom::thread;

use super::log::kept::{Kept, record};
use super::log::{AtomicUsize, Ordering, SpinLock};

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

/// Two CPUs write at once: each line is either kept whole or counted, and
/// once a later writer gets in, nothing lost goes unsaid.
#[test]
fn racing_writers_keep_or_count_every_byte() {
    loom::model(|| {
        let log = Arc::new(kept_log());
        let lost = Arc::new(AtomicUsize::new(0));
        let writer = {
            let (log, lost) = (Arc::clone(&log), Arc::clone(&lost));
            thread::spawn(move || record(&log, &lost, b"one\n", 2))
        };
        record(&log, &lost, b"two\n", 2);
        writer.join().unwrap();
        let missed = lost.load(Ordering::Relaxed);
        let kept = bytes(&log);
        let lines = [&b"one\n"[..], b"two\n"];
        let present = lines
            .iter()
            .filter(|line| kept.windows(line.len()).any(|window| window == **line))
            .count();
        assert_eq!(
            present * 4 + missed,
            8,
            "a line was neither kept nor counted"
        );
        record(&log, &lost, b"end\n", 2);
        let after = bytes(&log);
        assert_eq!(
            after.windows(NOTE.len()).any(|window| window == NOTE),
            missed > 0
        );
        assert_eq!(lost.load(Ordering::Relaxed), 0);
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
