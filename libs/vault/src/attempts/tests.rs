use super::{Attempts, FREE, KEPT, delay};

const OTHERS: [&str; KEPT] = ["b", "c", "d", "e", "f", "g", "h", "i"];

#[test]
fn the_delay_starts_at_the_last_free_attempt_and_doubles_up_to_an_hour() {
    assert_eq!(delay(FREE - 1), 0);
    assert_eq!(delay(FREE), 1000);
    assert_eq!(delay(FREE + 1), 2000);
    assert_eq!(delay(u32::MAX), 3_600_000);
}

#[test]
fn failing_other_names_does_not_cancel_a_wait() {
    let mut attempts = Attempts::new(0);
    attempts.failed("ana", 10_000);
    for other in OTHERS {
        attempts.failed(other, 10_100);
    }
    assert!(attempts.waiting("ana", FREE + 1, 10_500));
    assert!(attempts.waiting("ana", FREE + 1, 11_999));
    assert!(!attempts.waiting("ana", FREE + 1, 12_000));
}

#[test]
fn a_name_never_seen_waits_from_the_start() {
    let attempts = Attempts::new(50_000);
    assert!(!attempts.waiting("ana", FREE - 1, 50_000));
    assert!(attempts.waiting("ana", FREE, 50_999));
    assert!(!attempts.waiting("ana", FREE, 51_000));
}

#[test]
fn trying_names_that_must_wait_never_locks_out_another() {
    let mut attempts = Attempts::new(0);
    for other in OTHERS {
        attempts.failed(other, 0);
    }
    for now in 0..100 {
        for other in OTHERS {
            assert!(attempts.waiting(other, FREE + 12, now));
        }
    }
    assert!(!attempts.waiting("ana", FREE, 1000));
}

#[test]
fn a_right_password_forgets_the_name() {
    let mut attempts = Attempts::new(0);
    attempts.failed("ana", 5_000);
    attempts.forget("ana");
    assert!(!attempts.waiting("ana", FREE, 5_000));
}
