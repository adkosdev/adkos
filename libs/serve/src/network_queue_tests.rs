extern crate std;

use core::cell::RefCell;
use std::vec;
use std::vec::Vec;

use adkos_protocols::network_queue::{
    Failure, Offload, Piece, PostRequest, ReceiveRequest, Received, SendRequest,
};
use adkos_wire::List;

use crate::block::Page;
use crate::network_queue::{MAX_DEPTH, PACKET, REGIONS, Receiver, Sender};
use crate::regions::{MAX_REGION, Region};

struct Lent(RefCell<Vec<u8>>);

impl Lent {
    fn of(bytes: usize) -> Self {
        Self(RefCell::new(
            (0..bytes).map(|at| (at % 251).to_le_bytes()[0]).collect(),
        ))
    }
}

impl Page for &Lent {
    fn read_bytes(&self, offset: usize, out: &mut [u8]) -> usize {
        out.copy_from_slice(&self.0.borrow()[offset..][..out.len()]);
        out.len()
    }

    fn write_bytes(&self, offset: usize, bytes: &[u8]) -> usize {
        self.0.borrow_mut()[offset..][..bytes.len()].copy_from_slice(bytes);
        bytes.len()
    }
}

impl Region for &Lent {
    fn bytes(&self) -> u64 {
        self.0.borrow().len() as u64
    }
}

fn piece(region: u32, offset: u64, length: u32) -> Piece {
    Piece::default()
        .with_region(region)
        .with_offset(offset)
        .with_length(length)
}

fn send(pieces: &[Piece]) -> SendRequest {
    SendRequest::default().with_pieces(List::from_slice(pieces).unwrap())
}

fn post(posted: u32, count: u16, offset: u64) -> PostRequest {
    PostRequest::default()
        .with_posted(posted)
        .with_count(count)
        .with_offset(offset)
}

fn receive(most: u16, wait: u32) -> ReceiveRequest {
    ReceiveRequest::default().with_most(most).with_wait(wait)
}

/// The number, the length and whether it goes on of each piece.
fn told(packets: &[Received]) -> Vec<(u32, u32, bool)> {
    packets
        .iter()
        .map(|told| (told.posted, told.length, told.more))
        .collect()
}

#[test]
fn a_packet_is_the_pieces_in_order() {
    let lent = Lent::of(4096);
    let mut sender = Sender::default();
    let region = sender.regions.lend(&lent).unwrap();
    let mut packet = [0; PACKET];
    let pieces = [piece(region, 7, 14), piece(region, 100, 50)];
    assert_eq!(sender.packet(&send(&pieces), &mut packet), Ok(64));
    let held = lent.0.borrow();
    assert_eq!(packet[..14], held[7..21]);
    assert_eq!(packet[14..64], held[100..150]);
    let most = u32::try_from(PACKET).unwrap();
    for (pieces, answer) in [
        (&[][..], Err(Failure::Refused)),
        (&[piece(region, 0, 13)], Err(Failure::Refused)),
        (&[piece(region, 0, 14)], Ok(14)),
        (&[piece(region, 0, most)], Ok(PACKET)),
        (&[piece(region, 0, most + 1)], Err(Failure::Refused)),
        (&[piece(region, 0, u32::MAX)], Err(Failure::Refused)),
        (
            &[piece(region, 0, most), piece(region, 0, 1)],
            Err(Failure::Refused),
        ),
        (&[piece(region, 4083, 14)], Err(Failure::Refused)),
        (&[piece(region, u64::MAX, 14)], Err(Failure::Refused)),
        (&[piece(region + 1, 0, 14)], Err(Failure::Refused)),
        (&[piece(u32::MAX, 0, 14)], Err(Failure::Refused)),
    ] {
        assert_eq!(
            sender.packet(&send(pieces), &mut packet),
            answer,
            "{pieces:?}"
        );
    }
    let good = send(&[piece(region, 0, 14)]);
    for asks in [
        good.with_offload(Some(Offload::default())),
        good.with_vlan(Some(1)),
        good.with_stamp(true),
        good.with_launch(Some(0)),
    ] {
        assert_eq!(sender.packet(&asks, &mut packet), Err(Failure::Refused));
    }
}

#[test]
fn regions_are_few_and_short() {
    struct Long(u64);
    impl Page for Long {
        fn read_bytes(&self, _: usize, _: &mut [u8]) -> usize {
            0
        }
        fn write_bytes(&self, _: usize, _: &[u8]) -> usize {
            0
        }
    }
    impl Region for Long {
        fn bytes(&self) -> u64 {
            self.0
        }
    }
    let mut sender = Sender::default();
    for bytes in [MAX_REGION + 1, 10 * MAX_REGION, u64::MAX] {
        assert_eq!(sender.regions.lend(Long(bytes)), None);
    }
    for number in (0..).take(REGIONS) {
        assert_eq!(sender.regions.lend(Long(MAX_REGION)), Some(number));
    }
    assert_eq!(sender.regions.lend(Long(1)), None);
    assert_eq!(sender.regions.take_back(1), Some(()));
    assert_eq!(sender.regions.take_back(1), None);
    assert_eq!(sender.regions.take_back(u32::MAX), None);
    assert_eq!(sender.regions.lend(Long(1)), Some(1));
}

#[test]
fn a_queue_holds_the_largest_packet_and_no_more_than_the_most() {
    for (depth, size, opens) in [
        (1, 1536, true),
        (1, 1472, false),
        (2, 1472, true),
        (24, 64, true),
        (23, 64, false),
        (MAX_DEPTH, 2048, true),
        (MAX_DEPTH + 1, 2048, false),
        (10 * MAX_DEPTH, 2048, false),
        (u32::MAX, 2048, false),
        (0, 2048, false),
        (32, 0, false),
        (32, 2000, false),
    ] {
        let queue = Receiver::<&Lent>::new(depth, size);
        assert_eq!(queue.is_some(), opens, "{depth} {size}");
    }
}

#[test]
fn packets_go_to_the_memory_posted_first() {
    let lent = Lent::of(8192);
    let mut queue = Receiver::new(4, 1536).unwrap();
    queue.regions.lend(&lent).unwrap();
    assert_eq!(queue.post(&post(5, 2, 1536)), Ok(()));
    assert_eq!(queue.receive(receive(4, 2000)), Ok(()));
    assert_eq!((queue.due(), queue.answer(u64::MAX)), (None, None));
    queue.deliver(&[1; 60], 10);
    assert_eq!((queue.due(), queue.answer(11)), (Some(12), None));
    queue.deliver(&[2; 1514], 11);
    queue.deliver(&[3; 60], 11);
    assert_eq!(queue.due(), Some(0));
    let answer = queue.answer(11).unwrap();
    assert_eq!(answer.dropped, 1);
    let pieces = told(answer.packets.as_slice());
    assert_eq!(pieces, [(5, 60, false), (6, 1514, false)]);
    let held = lent.0.borrow();
    assert!(held[1536..1596].iter().all(|&byte| byte == 1));
    assert!(held[3072..3072 + 1514].iter().all(|&byte| byte == 2));
    assert_eq!(held[1596], 90);
}

#[test]
fn a_packet_longer_than_a_piece_goes_on_in_the_next_and_is_told_whole() {
    let lent = Lent::of(64 * 64);
    let mut queue = Receiver::new(32, 64).unwrap();
    queue.regions.lend(&lent).unwrap();
    assert_eq!(queue.post(&post(0, 27, 0)), Ok(()));
    queue.deliver(&[1; 64], 0);
    queue.deliver(&[2; 1514], 0);
    queue.deliver(&[3; 129], 0);
    for most in [0, 23, 65, u16::MAX] {
        assert_eq!(queue.receive(receive(most, 0)), Err(Failure::Refused));
    }
    assert_eq!(queue.receive(receive(24, 0)), Ok(()));
    assert_eq!(queue.receive(receive(24, 0)), Err(Failure::Refused));
    let first = queue.answer(0).unwrap();
    assert_eq!(
        (first.dropped, told(first.packets.as_slice())),
        (1, vec![(0, 64, false)])
    );
    assert_eq!(queue.receive(receive(24, 0)), Ok(()));
    let second = told(queue.answer(0).unwrap().packets.as_slice());
    assert_eq!(second.len(), 24);
    assert_eq!((second[0], second[23]), ((1, 64, true), (24, 42, false)));
    assert!(second[..23].iter().all(|told| told.2));
}

#[test]
fn memory_is_posted_once_and_taken_back_only_when_it_is_free() {
    let lent = Lent::of(8 * 1536);
    let mut queue = Receiver::new(4, 1536).unwrap();
    let region = queue.regions.lend(&lent).unwrap();
    for (bad, failure) in [
        (post(0, 0, 0), Failure::Refused),
        (post(u32::MAX, 1, 0), Failure::Refused),
        (post(0, 1, 32), Failure::Refused),
        (post(0, 1, 7 * 1536 + 64), Failure::Refused),
        (post(0, 9, 0), Failure::Refused),
        (post(0, u16::MAX, 0), Failure::Refused),
        (post(0, 1, 0).with_region(1), Failure::Refused),
        (
            post(0, 1, 0).with_headers(Some(piece(0, 0, 64))),
            Failure::Refused,
        ),
        (post(0, 5, 0), Failure::Full),
    ] {
        assert_eq!(queue.post(&bad), Err(failure), "{bad:?}");
    }
    assert_eq!(queue.post(&post(1, 2, 0)), Ok(()));
    queue.deliver(&[1; 60], 0);
    for taken in [post(0, 2, 3072), post(2, 1, 3072)] {
        assert_eq!(queue.post(&taken), Err(Failure::Refused));
    }
    assert_eq!(queue.post(&post(3, 3, 3072)), Err(Failure::Full));
    assert_eq!(queue.post(&post(3, 2, 3072)), Ok(()));
    assert_eq!(queue.take_back(region), Err(Failure::Refused));
    assert!(!queue.cancel());
    assert_eq!(queue.take_back(region), Ok(()));
    assert_eq!(queue.take_back(region), Err(Failure::Refused));
}

#[test]
fn a_cancel_ends_the_wait_and_a_queue_without_memory_answers_at_once() {
    let lent = Lent::of(1536);
    let mut queue = Receiver::new(4, 1536).unwrap();
    queue.regions.lend(&lent).unwrap();
    assert_eq!(queue.post(&post(0, 1, 0)), Ok(()));
    assert_eq!(queue.receive(receive(4, u32::MAX)), Ok(()));
    assert!(queue.cancel());
    assert_eq!(queue.due(), None);
    queue.deliver(&[1; 60], 0);
    queue.deliver(&[], 0);
    assert_eq!(queue.receive(receive(4, u32::MAX)), Ok(()));
    let answer = queue.answer(0).unwrap();
    assert_eq!((answer.dropped, answer.packets.as_slice().len()), (1, 0));
}

#[test]
fn there_is_room_while_the_largest_packet_fits() {
    let lent = Lent::of(4096);
    let mut receiver = Receiver::new(4, 1024).unwrap();
    receiver.regions.lend(&lent).unwrap();
    assert!(!receiver.has_room());
    receiver.post(&post(0, 1, 0)).unwrap();
    assert!(!receiver.has_room());
    receiver.post(&post(1, 2, 1024)).unwrap();
    assert!(receiver.has_room());
    receiver.deliver(&[1; 1025], 0);
    assert!(!receiver.has_room());
}
