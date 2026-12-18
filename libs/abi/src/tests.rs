extern crate std;

use std::string::ToString;

use super::{Error, MAX_ERROR_CODE, MAX_IMAGE, NO_HANDLE};

#[test]
fn errors_are_small_negative_codes_that_decode_back() {
    assert_eq!(Error::BadCall.code(), u64::MAX);
    assert_eq!(Error::TimedOut.code(), 10u64.wrapping_neg());
    assert_eq!(Error::Unknown.code(), 4095u64.wrapping_neg());
    for error in Error::ALL {
        assert_eq!(Error::decode(error.code()), Err(error));
        assert!(!error.advice().is_empty());
    }
}

#[test]
fn the_error_range_holds_only_errors() {
    let lowest = MAX_ERROR_CODE.wrapping_neg();
    for value in [0, 1, 4096, lowest - 1] {
        assert_eq!(Error::decode(value), Ok(value));
    }
    for unknown in [lowest, lowest + 1, 11u64.wrapping_neg()] {
        assert_eq!(Error::decode(unknown), Err(Error::Unknown));
    }
}

#[test]
fn no_handle_lies_just_below_the_errors() {
    assert_eq!(NO_HANDLE, MAX_ERROR_CODE.wrapping_neg() - 1);
    assert_eq!(Error::decode(NO_HANDLE), Ok(NO_HANDLE));
}

#[test]
fn an_error_shows_its_name_and_advice() {
    assert_eq!(
        Error::TimedOut.to_string(),
        "TimedOut: try again later or with a longer time limit"
    );
}

#[test]
fn every_error_gives_its_own_advice() {
    for (index, error) in Error::ALL.iter().enumerate() {
        for other in &Error::ALL[index + 1..] {
            assert_ne!(error.advice(), other.advice(), "{error:?} {other:?}");
        }
    }
}

#[test]
fn an_image_may_span_whole_pages() {
    assert!(MAX_IMAGE >= 4096 && MAX_IMAGE.is_multiple_of(4096));
}

#[test]
fn launch_options_and_start_words_round_trip() {
    use super::Quota;
    use super::process::{Launch, Start};
    let launch = Launch {
        arguments: (0x1000, 3),
        handles: (0x2000, 2),
        quota: Quota {
            pages: 4,
            handles: 5,
            messages: 6,
            programs: 7,
        },
    };
    let mut bytes = [0; Launch::SIZE];
    for (chunk, word) in bytes.as_chunks_mut::<8>().0.iter_mut().zip(launch.words()) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    assert_eq!(Launch::decode(&bytes), Some(launch));
    assert_eq!(Launch::decode(&bytes[..Launch::SIZE - 1]), None);
    let start = Start {
        parent: 2,
        arguments: 9,
    };
    assert_eq!(Start::decode(start.word()), start);
    assert_eq!(start.word(), 2 | 9 << 32);
}

#[test]
fn the_queue_layout_is_fixed() {
    use super::queue;
    assert_eq!(queue::COMPLETIONS, 200);
    assert!(queue::COMPLETIONS + 2 * queue::SLOTS <= u64::try_from(queue::WORDS).unwrap());
}
