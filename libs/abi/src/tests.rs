extern crate std;

use std::string::ToString;
use std::vec;
use std::vec::Vec;

use super::{
    DmaOptions, Error, LARGE_DMA, MAX_DMA, MAX_ERROR_CODE, MAX_IMAGE, MAX_MESSAGE,
    MAX_MESSAGE_HANDLES, NO_HANDLE, PAGE, message, rights,
};

#[test]
fn the_largest_sizes_are_what_the_abi_says() {
    use super::{LARGE_DMA, MAX_ALLOCATION, MAX_DMA, MAX_SHARED, PAGE};
    assert_eq!(MAX_DMA, 0x1_0000);
    assert_eq!([MAX_SHARED, LARGE_DMA], [0x20_0000; 2]);
    assert_eq!(MAX_ALLOCATION, 0x40_0000);
    for size in [MAX_DMA, MAX_SHARED, LARGE_DMA, MAX_ALLOCATION] {
        assert!(size.is_multiple_of(PAGE));
    }
}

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
            memory: 4 * PAGE,
            handles: 5,
            messages: 6,
            programs: 7,
        },
    };
    let bytes = launch.encode();
    assert_eq!(bytes[..8], (Launch::SIZE as u64).to_le_bytes());
    assert_eq!(Launch::decode(&bytes), Ok(launch));
    assert_eq!(
        Launch::decode(&bytes[..Launch::SIZE - 8]),
        Err(Error::BadCall)
    );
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
    assert_eq!(
        [
            queue::SUBMITTED,
            queue::TAKEN,
            queue::COMPLETED,
            queue::READ
        ],
        [0, 1, 2, 3]
    );
    assert_eq!((queue::SUBMISSIONS, queue::COMPLETIONS), (8, 200));
    assert!(queue::COMPLETIONS + 2 * queue::SLOTS <= u64::try_from(queue::WORDS).unwrap());
}

fn sized_options(size: usize, fill: u8) -> Vec<u8> {
    let mut bytes = vec![fill; size];
    if let Some(first) = bytes.get_mut(..8) {
        first.copy_from_slice(&(size as u64).to_le_bytes());
    }
    bytes
}

#[test]
fn shorter_launch_options_read_their_missing_fields_as_zero() {
    use super::process::Launch;
    let full = Launch {
        arguments: (1, 2),
        handles: (3, 4),
        ..Launch::default()
    };
    let mut older = full.encode()[..40].to_vec();
    older[..8].copy_from_slice(&40_u64.to_le_bytes());
    assert_eq!(Launch::decode(&older), Ok(full));
    assert_eq!(Launch::decode(&sized_options(8, 0)), Ok(Launch::default()));
}

#[test]
fn longer_launch_options_pass_only_with_zero_words_past_the_known_fields() {
    use super::{MAX_OPTIONS, process::Launch};
    let mut newer = Launch::default().encode().to_vec();
    newer.resize(Launch::SIZE + 8, 0);
    newer[..8].copy_from_slice(&((Launch::SIZE + 8) as u64).to_le_bytes());
    assert_eq!(Launch::decode(&newer), Ok(Launch::default()));
    newer[Launch::SIZE] = 1;
    assert_eq!(Launch::decode(&newer), Err(Error::BadCall));
    assert_eq!(
        Launch::decode(&sized_options(MAX_OPTIONS, 0)),
        Ok(Launch::default())
    );
    let mut last = sized_options(MAX_OPTIONS, 0);
    last[MAX_OPTIONS - 1] = 1;
    assert_eq!(Launch::decode(&last), Err(Error::BadCall));
}

#[test]
fn launch_option_sizes_past_the_limit_or_not_whole_words_are_refused() {
    use super::{MAX_OPTIONS, options_size, process::Launch};
    for size in [
        0,
        1,
        7,
        9,
        Launch::SIZE as u64 - 1,
        MAX_OPTIONS as u64 + 8,
        MAX_OPTIONS as u64 * 10,
        1 << 32,
        u64::MAX,
    ] {
        assert_eq!(
            options_size(&size.to_le_bytes()),
            Err(Error::BadCall),
            "{size}"
        );
    }
    assert_eq!(options_size(&[8, 0, 0]), Err(Error::BadAddress));
    assert_eq!(
        Launch::decode(&sized_options(MAX_OPTIONS * 10, 0)),
        Err(Error::BadCall)
    );
    let mut lying = Launch::default().encode();
    lying[..8].copy_from_slice(&16_u64.to_le_bytes());
    assert_eq!(Launch::decode(&lying), Err(Error::BadCall));
}

fn dma_options(words: [u64; 4]) -> Result<DmaOptions, Error> {
    DmaOptions::decode(words.map(u64::to_le_bytes).as_flattened())
}

#[test]
fn dma_options_round_trip_and_take_only_the_sizes_there_are() {
    for bytes in [1, 4096, 4097, MAX_DMA, LARGE_DMA] {
        let asked = DmaOptions {
            bytes,
            address_bits: 32,
            subdomain: 0,
        };
        assert_eq!(dma_options(asked.words()), Ok(asked));
    }
    for bytes in [
        0,
        MAX_DMA + 1,
        MAX_DMA * 10,
        LARGE_DMA - 1,
        LARGE_DMA + 1,
        LARGE_DMA * 10,
        u64::MAX,
    ] {
        assert_eq!(
            dma_options([32, bytes, 0, 0]),
            Err(Error::BadCall),
            "{bytes}"
        );
    }
}

#[test]
fn dma_options_say_the_last_address_a_device_reaches() {
    for (bits, last) in [
        (0, u64::MAX),
        (1, 1),
        (12, 0xfff),
        (32, 0xffff_ffff),
        (63, u64::MAX / 2),
        (64, u64::MAX),
    ] {
        let asked = dma_options([32, 1, bits, 0]).unwrap();
        assert_eq!(asked.last_address(), last, "{bits} bits");
    }
    for bits in [65, 128, u64::MAX] {
        assert_eq!(dma_options([32, 1, bits, 0]), Err(Error::BadCall), "{bits}");
    }
}

#[test]
fn dma_options_name_no_subdomain_yet_and_zero_anything_newer() {
    for subdomain in [1, 1 << 20, u64::MAX] {
        assert_eq!(dma_options([32, 1, 0, subdomain]), Err(Error::BadCall));
    }
    let mut newer = sized_options(40, 0);
    newer[8] = 1;
    assert!(DmaOptions::decode(&newer).is_ok());
    newer[32] = 1;
    assert_eq!(DmaOptions::decode(&newer), Err(Error::BadCall));
    let mut older = sized_options(16, 0);
    older[8] = 1;
    let least = DmaOptions {
        bytes: 1,
        ..DmaOptions::default()
    };
    assert_eq!(DmaOptions::decode(&older), Ok(least));
    assert_eq!(
        DmaOptions::decode(&sized_options(8, 0)),
        Err(Error::BadCall)
    );
    assert_eq!(dma_options([16, 1, 0, 0]), Err(Error::BadCall));
}

#[test]
fn an_endorsement_is_the_endorser_and_a_sha_512() {
    assert_eq!((super::endorsed::HASH, super::endorsed::BYTES), (64, 72));
}

#[test]
fn the_calls_of_one_architecture_have_the_numbers_of_its_range() {
    use super::{architecture, call};
    assert_eq!(call::own(architecture::X86_64), 0x8001_0000);
    assert_eq!(call::own(architecture::AARCH64), 0x8002_0000);
    assert_eq!(call::own(architecture::RISCV64), 0x8003_0000);
    assert_eq!([call::PORT_IN, call::PORT_OUT], [0x8001_0000, 0x8001_0001]);
}

#[test]
fn only_the_arguments_a_call_reads_may_be_nonzero() {
    use super::call;
    let read = [
        1, 3, 3, 1, 0, 4, 4, 0, 4, 3, 4, 4, 4, 0, 2, 2, 3, 1, 4, 4, 0, 1, 1, 0, 1, 2, 4, 4, 4, 4,
        1, 3, 1, 2, 1, 4,
    ];
    assert_eq!(read.len() as u64, call::ENDORSE + 1);
    for (number, read) in (0..).zip(read) {
        assert_eq!(call::arguments(number), read, "call {number}");
    }
    assert_eq!(call::arguments(call::UNMAP), 1);
    assert_eq!(call::arguments(call::CONFIRM), 1);
    assert_eq!(call::arguments(call::WAIT_SET), 0);
    assert_eq!(call::arguments(call::REGISTER), 2);
    assert_eq!(call::arguments(call::UNREGISTER), 2);
    assert_eq!(call::arguments(call::COLLECT), 4);
    assert_eq!(call::arguments(call::PORT_IN), 3);
    assert_eq!(call::arguments(call::PORT_OUT), 4);
    assert_eq!(call::arguments(u64::MAX), 4);
    assert!(call::unused_are_zero(call::CLOSE, &[u64::MAX, 0, 0, 0]));
    assert!(!call::unused_are_zero(call::CLOSE, &[0, 0, 0, 1]));
    assert!(!call::unused_are_zero(call::YIELD, &[1, 0, 0, 0]));
    assert!(call::unused_are_zero(call::SEND, &[u64::MAX; 4]));
}

#[test]
fn a_message_word_counts_bytes_and_handles_in_their_bits() {
    assert_eq!(message::word(4096, 16), 0x4_1000);
    for bytes in [0, 1, 32, MAX_MESSAGE, 8191] {
        for handles in 0..=MAX_MESSAGE_HANDLES {
            let word = message::word(bytes, handles);
            assert_eq!(message::counts(word), Some((bytes, handles)));
        }
    }
}

#[test]
fn a_message_word_past_its_bits_is_refused() {
    for handles in [MAX_MESSAGE_HANDLES + 1, 31, 160, usize::MAX] {
        assert_eq!(
            message::counts(message::word(1, handles)),
            None,
            "{handles}"
        );
    }
    assert_eq!(message::word(usize::MAX, usize::MAX), message::LARGEST);
    let most = message::counts(message::word(usize::MAX, 0));
    assert!(most.is_some_and(|(bytes, _)| bytes > MAX_MESSAGE));
    for bit in (13..14).chain(19..64) {
        assert_eq!(message::counts(1 << bit), None, "bit {bit}");
    }
}

#[test]
fn the_protocol_has_the_high_half_of_the_rights_and_the_kernel_the_low_one() {
    assert_eq!(rights::PROTOCOL.trailing_zeros(), 32);
    assert_eq!(rights::PROTOCOL.leading_ones(), 32);
    assert_eq!(rights::PROTOCOL & rights::ALL, 0);
    assert_eq!(rights::DEBUG & (rights::PROTOCOL | rights::ALL), 0);
}

#[test]
fn a_registration_reads_back_and_refuses_what_it_does_not_know() {
    use super::wait_set::{CLOSED, EDGE, LEVEL, READABLE, Registration, WRITABLE};
    let decode = |words: &[u64]| {
        let bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        Registration::decode(&bytes)
    };
    for signals in [READABLE, WRITABLE, READABLE | WRITABLE] {
        for mode in [EDGE, LEVEL] {
            let asked = Registration {
                handle: 5,
                key: u64::MAX,
                signals,
                mode,
            };
            assert_eq!(decode(&asked.words()), Ok(asked));
        }
    }
    assert_eq!(
        decode(&[32, 5, 6, READABLE]).map(|asked| asked.mode),
        Ok(EDGE)
    );
    assert!(decode(&[48, 5, 6, READABLE, LEVEL, 0]).is_ok());
    for refused in [
        [40, 5, 6, 0, EDGE].as_slice(),
        &[40, 5, 6, CLOSED, EDGE],
        &[40, 5, 6, CLOSED | READABLE, EDGE],
        &[40, 5, 6, u64::MAX, EDGE],
        &[40, 5, 6, READABLE, 2],
        &[40, 5, 6, READABLE],
        &[24, 5, 6],
        &[48, 5, 6, READABLE, LEVEL, 1],
    ] {
        assert_eq!(decode(refused), Err(Error::BadCall), "{refused:?}");
    }
}

#[test]
fn an_event_reads_back() {
    use super::wait_set::Event;
    let event = Event {
        key: 1,
        signals: 2,
        value: 3,
        registration: 4,
    };
    assert_eq!(event.words(), [1, 2, 3, 4]);
    assert_eq!(Event::decode(event.words()), event);
}
