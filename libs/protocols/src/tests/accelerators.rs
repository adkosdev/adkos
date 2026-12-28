//! The limits of what accelerators, their work and their memory send.

use adkos_wire::Error;

use super::limits::{Field, check, decode_as};
use crate::{compute, compute_context};

#[test]
fn the_name_of_an_accelerator_is_bounded() {
    check(
        |body| decode_as::<compute::DescribeResponse<'_>>(body),
        compute::MAX_NAME,
        64,
        Field {
            before: 0,
            item: 1,
            after: 6,
        },
    );
}

#[test]
fn the_heaps_of_an_accelerator_are_bounded() {
    check(
        |body| decode_as::<compute::DescribeResponse<'_>>(body),
        compute::MAX_HEAPS,
        8,
        Field {
            before: 6,
            item: 8,
            after: 0,
        },
    );
}

#[test]
fn the_engines_whose_time_is_told_are_bounded() {
    check(
        |body| decode_as::<compute::UsageResponse>(body),
        compute::MAX_ENGINES,
        16,
        Field {
            before: 4,
            item: 8,
            after: 0,
        },
    );
}

#[test]
fn the_name_of_a_command_format_is_bounded() {
    check(
        |body| decode_as::<compute_context::Description<'_>>(body),
        compute_context::MAX_NAME,
        64,
        Field {
            before: 0,
            item: 1,
            after: 44,
        },
    );
}

#[test]
fn the_heaps_a_context_sees_are_bounded() {
    check(
        |body| decode_as::<compute_context::Description<'_>>(body),
        compute_context::MAX_HEAPS,
        8,
        Field {
            before: 28,
            item: 14,
            after: 16,
        },
    );
}

#[test]
fn the_engines_a_context_sees_are_bounded() {
    check(
        |body| decode_as::<compute_context::Description<'_>>(body),
        compute_context::MAX_ENGINES,
        16,
        Field {
            before: 32,
            item: 6,
            after: 12,
        },
    );
}

#[test]
fn the_details_of_an_accelerator_are_bounded() {
    check(
        |body| decode_as::<compute_context::DetailsResponse<'_>>(body),
        compute_context::MAX_DETAILS,
        2048,
        Field {
            before: 0,
            item: 1,
            after: 4,
        },
    );
}

#[test]
fn the_options_of_an_allocation_are_bounded() {
    check(
        |body| decode_as::<compute_context::AllocateRequest<'_>>(body),
        compute_context::MAX_OPTIONS,
        256,
        Field {
            before: 14,
            item: 1,
            after: 0,
        },
    );
}

#[test]
fn the_work_asked_at_once_is_bounded() {
    check(
        |body| decode_as::<compute_context::SubmitRequest>(body),
        compute_context::MAX_WORK,
        16,
        Field {
            before: 4,
            item: 16,
            after: 8,
        },
    );
}

#[test]
fn the_points_waited_for_at_once_are_bounded() {
    check(
        |body| decode_as::<compute_context::SubmitRequest>(body),
        compute_context::MAX_POINTS,
        16,
        Field {
            before: 8,
            item: 12,
            after: 4,
        },
    );
}

#[test]
fn the_bindings_changed_at_once_are_bounded() {
    let bindings = |count: u32, items: usize| {
        let mut body = [[0; 4], count.to_le_bytes()].concat();
        for _ in 0..items {
            body.extend([0; 16]);
            body.extend(2_u32.to_le_bytes());
            body.push(1);
        }
        body.extend([0; 8]);
        decode_as::<compute_context::BindRequest>(&body)
    };
    assert_eq!(compute_context::MAX_BINDINGS, 16);
    assert_eq!(bindings(0, 0), Ok(()));
    assert_eq!(bindings(16, 16), Ok(()));
    for count in [17, 160, 1_000_000, u32::MAX] {
        assert_eq!(bindings(count, 160), Err(Error::Long));
    }
}
