//! Coverage: at least 102 code edges
//! What a hostile xHCI controller or hub hands the `xhci` driver: the event
//! TRBs it writes into the event ring, the hub ports and port status it
//! reports while the driver walks down a chain of hubs, and its extended
//! capability list. The readers must not panic and must keep their answers
//! inside the limits the driver relies on: ring offsets inside the ring, a
//! waited-for event only when it is that event (a command's names the
//! command's address, and one that tells the ring stopped answers no command), routes that fit 20 bits with
//! each hub's port in its own four bits, a speed and a translator that fit
//! their fields of a slot context, and a capability walk that ends.
#![no_main]

use adkos_hid::{
    MAX_HUB_PORTS,
    xhci::{
        COMMAND_EVENT, CYCLE, MAX_DEPTH, Place, RING_STOPPED, Ring, Sorted, TRANSFER_EVENT, TRB,
        TRBS, Trb, Wanted, legacy_support,
    },
};
use libfuzzer_sys::fuzz_target;

/// Reads the event ring as the controller filled it, at most two laps, and
/// sorts each event against the wanted one.
fn check_events(data: &[u8], wanted: Wanted) {
    let mut ring = Ring::new(0);
    for bytes in data.chunks_exact(TRB).cycle().take(2 * TRBS) {
        let at = ring.current();
        assert!(at <= (TRBS - 1) * TRB && at.is_multiple_of(TRB), "{at}");
        let word = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
        let control = word(12);
        if !ring.holds(control) {
            break;
        }
        ring.consumed();
        let event = Trb {
            parameter: u64::from_le_bytes(bytes[..8].try_into().unwrap()),
            status: word(8),
            control,
        };
        let stopped = event.code() == RING_STOPPED;
        let same = match wanted {
            Wanted::Command(at) => {
                event.kind() == COMMAND_EVENT && !stopped && event.parameter == at
            }
            Wanted::RingStopped => event.kind() == COMMAND_EVENT && stopped,
            Wanted::Transfer { slot, endpoint } => {
                event.kind() == TRANSFER_EVENT
                    && event.slot() == slot
                    && event.endpoint() == endpoint
            }
        };
        match wanted.sort(event) {
            Sorted::Done(done) => assert!(same && done == event && (stopped || done.succeeded())),
            Sorted::Failed(code) => assert!(same && code == event.code() && !event.succeeded()),
            Sorted::Other(other) => assert!(!same && other.kind() == TRANSFER_EVENT),
            Sorted::Ignored => assert_ne!(event.kind(), TRANSFER_EVENT),
        }
    }
}

/// Pushes `count` TRBs: the link TRB is never overwritten, and it is handed
/// its cycle bit once per lap, the lap's own.
fn check_transfers(count: u16) {
    let mut ring = Ring::new(4096);
    for pushed in 1..=usize::from(count) {
        let lap = ring.cycle();
        assert!(ring.current() < ring.start() + (TRBS - 1) * TRB);
        let link = ring.produced();
        assert_eq!(link.is_some(), pushed % (TRBS - 1) == 0);
        if let Some(cycle) = link {
            assert_eq!(cycle, lap);
            assert_eq!(ring.cycle(), lap ^ CYCLE);
        }
    }
}

/// Walks down hubs from a root port, each step a hub port, the status it
/// reports for it and the hub's slot. The root port's speed ID is any a
/// port status register can hold.
fn check_route(data: &[u8], speed: u8) {
    let mut place = Place::root(1, u32::from(speed & 0xf));
    for step in data.chunks_exact(4) {
        let &[port, low, high, slot] = step else {
            unreachable!()
        };
        let Some(below) = place.below(port, u16::from_le_bytes([low, high]), u32::from(slot))
        else {
            assert!(place.depth >= MAX_DEPTH || !(1..=MAX_HUB_PORTS).contains(&port));
            continue;
        };
        assert_eq!(below.depth, place.depth + 1);
        assert!(below.depth <= MAX_DEPTH && below.route < 1 << 20);
        assert_eq!(below.route >> (place.depth * 4), u32::from(port));
        assert_eq!(below.route & ((1 << (place.depth * 4)) - 1), place.route);
        assert!(below.translator >> 8 <= u32::from(MAX_HUB_PORTS));
        assert!(below.speed <= 0xf);
        let shown = below.to_string();
        assert_eq!(shown.matches('.').count(), below.depth as usize, "{shown}");
        place = below;
    }
}

/// Walks a capability list in registers the fuzzer fills; a read past them
/// gives all ones, as unmapped registers read.
fn check_capabilities(data: &[u8], start: u8) {
    let words: Vec<u32> = data
        .chunks_exact(4)
        .map(|word| u32::from_le_bytes(word.try_into().unwrap()))
        .collect();
    let mut reads = 0;
    let read = |at: usize| {
        reads += 1;
        words.get(at / 4).copied().unwrap_or(u32::MAX)
    };
    if let Some(at) = legacy_support(usize::from(start) * 4, read) {
        assert_eq!(words[at / 4] & 0xff, 1);
    }
    assert!(reads <= 64);
}

fuzz_target!(|data: &[u8]| {
    let Some((&[kind, slot, endpoint, speed, count_low, count_high, start], rest)) =
        data.split_first_chunk::<7>()
    else {
        return;
    };
    let wanted = if u32::from(kind & 0x3f) == COMMAND_EVENT {
        let first = rest.first_chunk().copied().unwrap_or_default();
        if slot == 0 {
            Wanted::RingStopped
        } else {
            Wanted::Command(u64::from_le_bytes(first))
        }
    } else {
        Wanted::Transfer {
            slot: u32::from(slot),
            endpoint: u32::from(endpoint & 0x1f),
        }
    };
    check_events(rest, wanted);
    check_transfers(u16::from_le_bytes([count_low, count_high]) % 512);
    check_route(rest, speed);
    check_capabilities(rest, start);
});
