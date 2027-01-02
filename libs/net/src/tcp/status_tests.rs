//! What a program is told of its connections, seen from the other end.

extern crate std;

use std::vec::Vec;

use super::peer::{TcpPeer, tcp_of};
use super::{ACK, BUFFER, Broken, FIN, RETRIES, RST, SYN, Status};
use crate::peer::{GIVEN, SERVER, leased, udp_frame};
use crate::{FRAME, Limit, Owner, Stack};

const PROGRAM: Owner = 1;
const OTHER: Owner = 2;

/// A connection that [`PROGRAM`] took on a port, after another program took one
/// on its own.
fn connected() -> (Stack, TcpPeer, u16) {
    let mut stack = leased(Limit::new(4, 4));
    for (owner, port) in [(OTHER, 8), (PROGRAM, 7)] {
        stack.grant(owner, Limit::new(4, 4));
        assert!(stack.listen(owner, port));
    }
    TcpPeer::open(&mut stack, 5000, 8).unwrap();
    stack.accept(OTHER, 8).unwrap();
    assert!(!stack.is_waited_for(PROGRAM, 7));
    let peer = TcpPeer::open(&mut stack, 5000, 7).unwrap();
    assert!(stack.is_waited_for(PROGRAM, 7) && !stack.is_waited_for(OTHER, 7));
    let (id, ..) = stack.accept(PROGRAM, 7).unwrap();
    assert!(!stack.is_waited_for(PROGRAM, 7));
    (stack, peer, id)
}

/// The flags and data of what closing the connection sends.
fn closed(stack: &mut Stack, id: u16) -> (u8, Vec<u8>) {
    let mut frame = [0; FRAME];
    let (len, _) = stack.close(PROGRAM, id, &mut frame);
    let (flags, data) = tcp_of(&frame[..len]).unwrap();
    (flags, data.to_vec())
}

#[test]
fn a_status_tells_what_waits_and_what_there_is_room_for() {
    let (mut stack, mut peer, id) = connected();
    let quiet = Status {
        unread: 0,
        room: BUFFER,
        has_ended: false,
        is_opening: false,
        has_finished: false,
        broken: None,
    };
    assert_eq!(stack.status(PROGRAM, id), Some(quiet));
    let answer = peer.say(&mut stack, b"hello");
    assert_eq!(tcp_of(&answer), Some((ACK, &b""[..])));
    let mut frame = [0; FRAME];
    let (written, sent) = stack.write(PROGRAM, id, b"back", &mut frame);
    assert_eq!(written, Ok(4));
    assert_eq!(tcp_of(&frame[..sent]).unwrap().1, b"back");
    let told = stack.status(PROGRAM, id).unwrap();
    assert_eq!((told.unread, told.room), (5, BUFFER - 4));
    assert_eq!(stack.unread(PROGRAM, id), b"hello");
    peer.hears(&mut stack, 4);
    peer.ends(&mut stack);
    let told = stack.status(PROGRAM, id).unwrap();
    assert_eq!(
        (told.room, told.has_ended, told.broken),
        (BUFFER, true, None)
    );
}

#[test]
fn nobody_is_told_of_a_connection_of_another() {
    let (mut stack, mut peer, id) = connected();
    peer.say(&mut stack, b"hello");
    for (owner, id) in [(OTHER, id), (PROGRAM, id + 1), (PROGRAM, 0)] {
        assert_eq!(stack.status(owner, id), None);
        assert_eq!(stack.unread(owner, id), b"");
    }
}

#[test]
fn a_closed_connection_has_no_status() {
    let (mut stack, _, id) = connected();
    assert_eq!(closed(&mut stack, id), (ACK | FIN, Vec::new()));
    assert_eq!(stack.status(PROGRAM, id), None);
    assert_eq!(stack.unread(PROGRAM, id), b"");
}

#[test]
fn closing_breaks_off_only_if_something_is_left_to_read() {
    for ends in [false, true] {
        for reads in [false, true] {
            let (mut stack, mut peer, id) = connected();
            peer.say(&mut stack, b"hello");
            if ends {
                peer.ends(&mut stack);
            }
            if reads {
                let (read, _) = stack.read(PROGRAM, id, &mut [0; 9], &mut [0; FRAME]);
                assert_eq!(read, Ok(5));
            }
            let (flags, _) = closed(&mut stack, id);
            let expected = if reads { FIN } else { RST };
            assert_eq!(flags & (FIN | RST), expected, "{ends} {reads}");
        }
    }
}

#[test]
fn a_status_tells_how_it_broke_off() {
    let (mut stack, mut peer, id) = connected();
    peer.say(&mut stack, b"hello");
    peer.breaks_off(&mut stack);
    let broken = Status {
        unread: 5,
        room: 0,
        has_ended: false,
        is_opening: false,
        has_finished: false,
        broken: Some(Broken::Reset),
    };
    assert_eq!(stack.status(PROGRAM, id), Some(broken));
    let (mut stack, _, id) = connected();
    let (written, _) = stack.write(PROGRAM, id, b"back", &mut [0; FRAME]);
    written.unwrap();
    for second in 1..=10 {
        stack.tick(second * 1000, &mut [0; FRAME]);
    }
    let told = stack.status(PROGRAM, id).unwrap();
    assert_eq!(told.broken, Some(Broken::TimedOut));
}

#[test]
fn a_port_closes_only_for_its_owner_and_breaks_off_who_waits() {
    let (mut stack, _, _) = connected();
    TcpPeer::open(&mut stack, 5001, 7).unwrap();
    let mut frame = [0; FRAME];
    stack.unlisten(OTHER, 7);
    assert!(stack.is_listening(7) && stack.is_waited_for(PROGRAM, 7));
    assert_eq!(stack.reset_unheard(&mut frame), None);
    stack.unlisten(PROGRAM, 7);
    assert!(!stack.is_listening(7) && !stack.is_waited_for(PROGRAM, 7));
    assert!(stack.is_listening(8));
    let len = stack.reset_unheard(&mut frame).unwrap();
    assert_eq!(tcp_of(&frame[..len]).unwrap().0 & RST, RST);
    assert_eq!(stack.reset_unheard(&mut frame), None);
    assert!(TcpPeer::open(&mut stack, 5002, 7).is_none());
}

/// A connection that [`PROGRAM`] asks the router for, and the frame that asks.
fn asked() -> (Stack, u16, Vec<u8>) {
    let mut stack = leased(Limit::new(1, 0));
    stack.receive(&udp_frame((SERVER, GIVEN), (1, 1), b""), &mut [0; FRAME]);
    let mut frame = [0; FRAME];
    let (id, len) = stack.connect(PROGRAM, (SERVER, 80), &mut frame);
    assert_eq!(tcp_of(&frame[..len]), Some((SYN, &b""[..])));
    (stack, id.unwrap(), frame[..len].to_vec())
}

#[test]
fn a_connection_that_goes_out_is_opening_until_the_peer_takes_it() {
    let (mut stack, id, frame) = asked();
    let told = stack.status(PROGRAM, id).unwrap();
    assert!(told.is_opening && !told.has_finished && told.room == 0);
    assert_eq!(stack.finish(PROGRAM, id, &mut [0; FRAME]), 0);
    assert!(TcpPeer::take(&mut stack, b"no frame").is_none());
    TcpPeer::take(&mut stack, &frame).unwrap();
    let told = stack.status(PROGRAM, id).unwrap();
    assert!(!told.is_opening && told.room == BUFFER);
    let (local, peer) = stack.ends(PROGRAM, id).unwrap();
    assert!(local >= 49152 && peer == (SERVER, 80));
    assert_eq!(stack.ends(OTHER, id), None);
}

#[test]
fn a_connection_that_never_opens_tells_why() {
    let (mut stack, id, frame) = asked();
    TcpPeer::reject(&mut stack, &frame).unwrap();
    let told = stack.status(PROGRAM, id).unwrap();
    assert_eq!(told.broken, Some(Broken::Rejected));
    let (mut stack, id, _) = asked();
    for second in 1..=u64::from(RETRIES) + 1 {
        assert_eq!(stack.status(PROGRAM, id).unwrap().broken, None);
        stack.tick(second * 1000, &mut [0; FRAME]);
    }
    let told = stack.status(PROGRAM, id).unwrap();
    assert!(!told.is_opening);
    assert_eq!(told.broken, Some(Broken::Unanswered));
}

#[test]
fn each_side_ends_on_its_own_and_the_end_is_kept() {
    for peer_first in [false, true] {
        let (mut stack, mut peer, id) = connected();
        let mut frame = [0; FRAME];
        if peer_first {
            peer.ends(&mut stack);
        }
        let len = stack.finish(PROGRAM, id, &mut frame);
        assert_eq!(tcp_of(&frame[..len]).unwrap().0, ACK | FIN);
        assert_eq!(stack.finish(PROGRAM, id, &mut frame), 0);
        let told = stack.status(PROGRAM, id).unwrap();
        assert!(told.has_finished && told.has_ended == peer_first && told.room == 0);
        peer.hears(&mut stack, 1);
        if !peer_first {
            peer.ends(&mut stack);
        }
        let told = stack.status(PROGRAM, id).unwrap();
        assert!(told.has_finished && told.has_ended && told.broken.is_none());
    }
    let (mut stack, mut peer, id) = connected();
    peer.ends(&mut stack);
    peer.breaks_off(&mut stack);
    let told = stack.status(PROGRAM, id).unwrap();
    assert!(told.has_ended && told.broken == Some(Broken::Reset));
    for (has_ended, broken) in [(true, None), (false, Some(Broken::Reset))] {
        let told = Status {
            has_ended,
            broken,
            ..told
        };
        assert!(told.is_over());
    }
    let (stack, _, id) = connected();
    assert!(!stack.status(PROGRAM, id).unwrap().is_over());
}
