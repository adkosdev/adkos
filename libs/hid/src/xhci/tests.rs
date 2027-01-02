use super::{
    COMMAND_EVENT, CYCLE, HIGH_SPEED, MAX_DEPTH, Place, Ring, SUPER_SPEED, Sorted, TRANSFER_EVENT,
    TRB, TRBS, Trb, Wanted, legacy_support, speed_id,
};

extern crate std;

use std::format;

const PORT_LOW_SPEED: u16 = 1 << 9;
const PORT_HIGH_SPEED: u16 = 1 << 10;

fn event(kind: u32, code: u32, slot: u32, endpoint: u32) -> Trb {
    Trb {
        parameter: 0,
        status: code << 24,
        control: slot << 24 | endpoint << 16 | kind << 10 | CYCLE,
    }
}

#[test]
fn a_trb_reads_back_its_fields() {
    let trb = Trb::new(7, 0x0d00_0010, TRANSFER_EVENT, 3 << 24 | 5 << 16);
    assert_eq!(
        (
            trb.kind(),
            trb.slot(),
            trb.endpoint(),
            trb.code(),
            trb.residual()
        ),
        (TRANSFER_EVENT, 3, 5, 13, 16)
    );
    assert!(trb.succeeded());
    let bytes = trb.bytes(CYCLE);
    assert_eq!(bytes[12] & 1, 1);
    assert_eq!(bytes[..8], 7_u64.to_le_bytes());
}

#[test]
fn a_transfer_ring_links_back_before_its_last_trb() {
    let mut ring = Ring::new(4096);
    for index in 0..TRBS - 2 {
        assert_eq!(ring.current(), 4096 + index * TRB);
        assert_eq!(ring.produced(), None);
    }
    assert_eq!(ring.produced(), Some(CYCLE));
    assert_eq!((ring.current(), ring.cycle()), (4096, 0));
    for _ in 0..TRBS - 2 {
        assert_eq!(ring.produced(), None);
    }
    assert_eq!(ring.produced(), Some(0));
    assert_eq!(ring.cycle(), CYCLE);
}

#[test]
fn the_event_ring_uses_every_trb_and_flips_its_cycle() {
    let mut ring = Ring::new(0);
    assert!(ring.holds(CYCLE) && !ring.holds(0));
    for _ in 0..TRBS - 1 {
        ring.consumed();
    }
    assert_eq!(ring.current(), (TRBS - 1) * TRB);
    ring.consumed();
    assert_eq!(ring.current(), 0);
    assert!(ring.holds(0) && !ring.holds(CYCLE));
}

#[test]
fn only_the_wanted_endpoint_completes_a_transfer() {
    let wanted = Wanted::Transfer {
        slot: 2,
        endpoint: 3,
    };
    let done = event(TRANSFER_EVENT, 1, 2, 3);
    assert_eq!(wanted.sort(done), Sorted::Done(done));
    assert_eq!(
        wanted.sort(event(TRANSFER_EVENT, 6, 2, 3)),
        Sorted::Failed(6)
    );
    let other = event(TRANSFER_EVENT, 1, 2, 4);
    assert_eq!(wanted.sort(other), Sorted::Other(other));
    let elsewhere = event(TRANSFER_EVENT, 1, 1, 3);
    assert_eq!(wanted.sort(elsewhere), Sorted::Other(elsewhere));
    assert_eq!(wanted.sort(event(COMMAND_EVENT, 1, 2, 3)), Sorted::Ignored);
}

#[test]
fn only_its_own_completion_answers_a_command() {
    let completion = |at, kind, code| Trb {
        parameter: at,
        ..event(kind, code, 5, 0)
    };
    let wanted = Wanted::Command(0x1010);
    let done = completion(0x1010, COMMAND_EVENT, 1);
    assert_eq!(wanted.sort(done), Sorted::Done(done));
    assert_eq!(
        wanted.sort(completion(0x1010, COMMAND_EVENT, 5)),
        Sorted::Failed(5)
    );
    let late = completion(0x1000, COMMAND_EVENT, 1);
    assert_eq!(wanted.sort(late), Sorted::Ignored);
    assert_eq!(wanted.sort(completion(0x1010, 34, 1)), Sorted::Ignored);
}

#[test]
fn a_stopped_ring_is_no_answer_to_a_command() {
    for at in [0, 0x1000, 0x1010] {
        for code in 0..=u32::from(u8::MAX) {
            let told = Trb {
                parameter: at,
                ..event(COMMAND_EVENT, code, 5, 0)
            };
            let stopped = Wanted::RingStopped.sort(told);
            if code == 24 {
                assert_eq!(stopped, Sorted::Done(told));
                assert_eq!(Wanted::Command(at).sort(told), Sorted::Ignored);
            } else {
                assert_eq!(stopped, Sorted::Ignored);
                assert_ne!(Wanted::Command(at).sort(told), Sorted::Ignored);
            }
        }
    }
    let transfer = event(TRANSFER_EVENT, 24, 2, 3);
    assert_eq!(Wanted::RingStopped.sort(transfer), Sorted::Other(transfer));
}

#[test]
fn a_route_holds_each_hub_port_and_stops_at_five_hubs() {
    let mut place = Place::root(3, HIGH_SPEED);
    for (port, depth) in [(1, 1), (15, 2), (4, 3), (2, 4), (9, 5)] {
        place = place.below(port, 0, 1).unwrap();
        assert_eq!(place.depth, depth);
    }
    assert_eq!(place.route, 0x9_24f1);
    assert_eq!(format!("{place}"), "3.1.15.4.2.9");
    assert_eq!(place.below(1, 0, 1), None);
    assert_eq!(MAX_DEPTH, 5);
}

#[test]
fn a_hub_port_out_of_range_is_refused() {
    let hub = Place::root(1, HIGH_SPEED);
    assert_eq!(hub.below(0, 0, 1), None);
    assert_eq!(hub.below(16, 0, 1), None);
    assert_eq!(hub.below(255, 0, 1), None);
}

#[test]
fn a_slow_device_behind_a_high_speed_hub_uses_its_translator() {
    let hub = Place::root(1, HIGH_SPEED);
    let keyboard = hub.below(4, PORT_LOW_SPEED, 0x1_07).unwrap();
    assert_eq!(keyboard.translator, 0x07 | 4 << 8);
    let below = keyboard.below(2, 0, 9).unwrap();
    assert_eq!(below.translator, keyboard.translator);
    let superspeed = Place::root(1, SUPER_SPEED + 1).below(2, PORT_LOW_SPEED, 3);
    assert_eq!(superspeed.unwrap().speed, SUPER_SPEED);
}

#[test]
fn the_legacy_capability_is_found_and_a_loop_ends() {
    let list = |at: usize| match at {
        0x500 => 0x0000_0402,
        0x510 => 0x0001_0001,
        _ => 0,
    };
    assert_eq!(legacy_support(0x500, list), Some(0x510));
    assert_eq!(legacy_support(0x500, |_| 0x0000_0002), None);
    let mut reads = 0;
    assert_eq!(
        legacy_support(0x500, |_| {
            reads += 1;
            0x0000_0102
        }),
        None
    );
    assert_eq!(reads, 64);
    assert_eq!(legacy_support(usize::MAX - 3, |_| 0x0000_ff02), None);
}

#[test]
fn a_command_names_its_slot_and_its_bytes_carry_the_cycle_bit() {
    let command = Trb::command(0x40, 9, 5);
    assert_eq!((command.slot(), command.kind()), (5, 9));
    let already_set = Trb::new(0, 0, 9, CYCLE);
    assert_eq!(already_set.bytes(CYCLE)[12] & 1, 1);
    assert_eq!(already_set.bytes(0)[12] & 1, 1);
}

#[test]
fn a_ring_starts_where_it_was_placed() {
    let mut ring = Ring::new(4096);
    ring.consumed();
    assert_eq!(ring.start(), 4096);
}

#[test]
fn a_high_speed_device_behind_a_high_speed_hub_needs_no_translator() {
    let hub = Place::root(1, HIGH_SPEED);
    let disk = hub.below(4, PORT_HIGH_SPEED, 7).unwrap();
    assert_eq!((disk.speed, disk.translator), (HIGH_SPEED, 0));
}

/// The value of the field in bits `low..high` when only `bit` is set.
fn alone(bit: u32, low: u32, high: u32) -> u32 {
    if (low..high).contains(&bit) {
        1 << bit.saturating_sub(low)
    } else {
        0
    }
}

#[test]
fn every_bit_of_an_event_and_a_port_belongs_to_its_field() {
    for bit in 0..32 {
        let trb = Trb {
            parameter: 0,
            status: 1 << bit,
            control: 1 << bit,
        };
        assert_eq!(trb.kind(), alone(bit, 10, 16), "bit {bit}");
        assert_eq!(trb.endpoint(), alone(bit, 16, 21), "bit {bit}");
        assert_eq!(trb.slot(), alone(bit, 24, 32), "bit {bit}");
        assert_eq!(trb.code(), alone(bit, 24, 32), "bit {bit}");
        assert_eq!(trb.residual(), alone(bit, 0, 24), "bit {bit}");
        assert_eq!(speed_id(1 << bit), alone(bit, 10, 14), "bit {bit}");
    }
}

#[test]
fn every_distance_to_the_next_capability_is_followed() {
    for distance in 0..=0xff_u32 {
        let start = 0x500;
        let read = |at| {
            if at == start {
                distance << 8 | 0xffff_00c0
            } else {
                1
            }
        };
        let next = usize::try_from(distance).unwrap() * 4;
        let expected = (distance != 0).then_some(start + next);
        assert_eq!(legacy_support(start, read), expected, "{distance}");
    }
}
