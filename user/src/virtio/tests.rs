use super::*;

const COMMON: u8 = 1;
const DEVICE: u8 = 4;

fn with_capabilities(first: u8) -> [u8; CONFIG_BYTES] {
    let mut config = [0; CONFIG_BYTES];
    config[STATUS_REGISTER] = HAS_CAPABILITIES;
    config[CAPABILITY_POINTER] = first;
    config
}

fn put(config: &mut [u8; CONFIG_BYTES], at: usize, kind: u8, next: u8) {
    config[at..][..4].copy_from_slice(&[VENDOR_SPECIFIC, next, 0, kind]);
}

#[test]
fn every_capability_pointer_is_aligned() {
    for pointer in 0..=u8::MAX {
        let offset = usize::from(pointer) / 4 * 4;
        assert_eq!(aligned(pointer), offset);
    }
}

#[test]
fn every_list_without_a_loop_fits_in_the_walk() {
    let headers = (CONFIG_BYTES - 0x40) / 16;
    assert!(MAX_CAPABILITIES >= headers);
    let mut config = with_capabilities(0x40);
    for index in 0..headers {
        let at = 0x40 + 16 * index;
        let next = u8::try_from(at + 16).unwrap_or(0);
        put(&mut config, at, COMMON, next);
    }
    put(&mut config, CONFIG_BYTES - 16, DEVICE, 0);
    assert_eq!(
        capability(&config, DEVICE).map(|(at, _)| at),
        Some(CONFIG_BYTES - 16)
    );
}

#[test]
fn a_list_that_loops_or_points_past_the_end_finds_nothing() {
    let headers = (CONFIG_BYTES - 0x40) / 16;
    assert!(
        MAX_CAPABILITIES > headers,
        "the walk goes round a loop before it stops"
    );
    let mut looping = with_capabilities(0x40);
    for index in 0..headers {
        let at = 0x40 + 16 * index;
        let next = u8::try_from(at + 16).unwrap_or(0x40);
        put(&mut looping, at, COMMON, next);
    }
    assert!(capability(&looping, DEVICE).is_none());
    let mut past_the_end = with_capabilities(u8::MAX);
    put(&mut past_the_end, 0x40, DEVICE, u8::MAX);
    assert!(capability(&past_the_end, DEVICE).is_none());
    let mut below_the_header = with_capabilities(0x40);
    put(&mut below_the_header, 0x40, COMMON, 0x10);
    assert!(capability(&below_the_header, DEVICE).is_none());
}

#[test]
fn a_reset_wait_ends_at_its_limit_and_counts_a_clock_jump_as_one_step() {
    let mut steady = reset_patience(0);
    for now in (1..RESET_LIMIT).step_by(50) {
        assert!(!steady.ran_out_at(now), "ended at {now}");
    }
    assert!(steady.ran_out_at(RESET_LIMIT));
    let mut jumped = reset_patience(0);
    let mut now = 1_000_000;
    let mut looks = 0;
    while !jumped.ran_out_at(now) {
        now += 100;
        looks += 1;
        assert!(looks <= 10 * RESET_LIMIT, "the wait never ends");
    }
    assert!(
        looks < RESET_LIMIT / 100,
        "the jump counted as more than one step"
    );
}

/// A capability list that loops, whose header of the wanted kind is read
/// only as the `wanted`-th header.
fn endless_walk(wanted: usize) -> Option<(usize, Region)> {
    let plain = [
        VENDOR_SPECIFIC,
        0x40,
        0,
        COMMON,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
    ];
    let found = [
        VENDOR_SPECIFIC,
        0x40,
        0,
        DEVICE,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
    ];
    let mut read = 0_usize;
    walk(0x40, DEVICE, |_| {
        read = read.saturating_add(1);
        Some(if read == wanted {
            &found[..]
        } else {
            &plain[..]
        })
    })
}

#[test]
fn a_list_that_loops_is_walked_at_most_its_limit() {
    assert!(endless_walk(MAX_CAPABILITIES).is_some());
    assert!(endless_walk(MAX_CAPABILITIES + 1).is_none());
    assert!(endless_walk(usize::MAX).is_none());
}

/// A configuration space that lists `caps` (type, BAR, offset, length) as
/// virtio capabilities from 0x40, the notify one 20 bytes long with
/// multiplier 4.
#[expect(
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    reason = "a few capabilities from 0x40 stay inside 256 bytes"
)]
fn virtio_space(caps: &[(u8, u8, u32, u32)]) -> [u8; 256] {
    let mut space = [0; 256];
    space[0x06] = 1 << 4;
    space[0x34] = 0x40;
    for (index, &(kind, bar, offset, len)) in caps.iter().enumerate() {
        let at = 0x40 + 0x20 * index;
        let next = if index + 1 == caps.len() {
            0
        } else {
            at + 0x20
        };
        space[at..at + 5].copy_from_slice(&[0x09, next as u8, 20, kind, bar]);
        space[at + 8..at + 12].copy_from_slice(&offset.to_le_bytes());
        space[at + 12..at + 16].copy_from_slice(&len.to_le_bytes());
        space[at + 16..at + 20].copy_from_slice(&4_u32.to_le_bytes());
    }
    space
}

#[test]
fn a_virtio_layout_lies_in_the_common_configuration_s_bar_and_registers() {
    let good = [
        (1, 4, 0, 0x38),
        (3, 4, 0x1000, 4),
        (4, 4, 0x2000, 8),
        (2, 4, 0x3000, 0x1000),
    ];
    let layout = Layout::find(&virtio_space(&good), 0x4000).unwrap();
    assert_eq!(
        layout.common,
        Region {
            bar: 4,
            offset: 0,
            len: 0x38
        }
    );
    assert_eq!(
        layout.notify,
        (
            Region {
                bar: 4,
                offset: 0x3000,
                len: 0x1000
            },
            4
        )
    );
    assert_eq!(layout.device.offset, 0x2000);
    assert!(
        Layout::find(&virtio_space(&good), 0x3fff).is_none(),
        "past the registers"
    );
    let mut other_bar = good;
    other_bar[2].1 = 1;
    assert!(Layout::find(&virtio_space(&other_bar), 0x4000).is_none());
    let mut short = good;
    short[0].3 = 0x30;
    assert!(Layout::find(&virtio_space(&short), 0x4000).is_none());
    let mut huge = good;
    huge[2].2 = u32::MAX;
    assert!(Layout::find(&virtio_space(&huge), 0x4000).is_none());
    assert!(
        Layout::find(&virtio_space(&good[..2]), 0x4000).is_none(),
        "no notify area"
    );
    let mut looping = virtio_space(&good[..1]);
    looping[0x41] = 0x40;
    assert!(Layout::find(&looping, 0x4000).is_none());
    assert!(Layout::find(&[0xff; 256], usize::MAX).is_none());
}

#[test]
fn a_space_that_lists_no_capabilities_has_none() {
    let mut config = with_capabilities(0x40);
    put(&mut config, 0x40, DEVICE, 0);
    assert!(capability(&config, DEVICE).is_some());
    config[STATUS_REGISTER] = !HAS_CAPABILITIES;
    assert!(capability(&config, DEVICE).is_none());
}

#[test]
fn a_queue_is_notified_inside_the_notification_area_or_not_at_all() {
    let area = |offset, len| Region {
        bar: 4,
        offset,
        len,
    };
    assert_eq!(notify_at((area(0x3000, 14), 4), 3), Ok(0x300c));
    assert_eq!(notify_at((area(0x3000, 13), 4), 3), Err(Error::BadAddress));
    assert_eq!(notify_at((area(0x3000, 14), 1), 3), Err(Error::BadAddress));
    let all = area(0x3000, usize::MAX);
    assert_eq!(notify_at((all, u32::MAX), 2), Err(Error::BadAddress));
    let last = area(usize::MAX, usize::MAX);
    assert_eq!(notify_at((last, 2), 1), Err(Error::BadAddress));
}

#[test]
fn an_address_is_written_low_half_first() {
    assert_eq!(halves(0x0123_4567_89ab_cdef), [0x89ab_cdef, 0x0123_4567]);
}

/// The second word of the features holds bits 32 to 63.
#[test]
fn the_features_asked_for_are_version_1_and_dma_through_the_iommu() {
    assert_eq!(halves(1 << 32 | 1 << 33), [0, VERSION_1 | ACCESS_PLATFORM]);
}
