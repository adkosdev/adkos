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
