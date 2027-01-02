extern crate std;

use std::vec::Vec;

use adkos_protocols::network::{
    AllRequest, DescribeRequest, DownRequest, Failure, ForgetRequest, GroupsRequest, Kind,
    LinkRequest, Offloads, OpenRequest, Request, SpreadRequest, SteerRequest, UpRequest,
};
use adkos_wire::Bytes;

use crate::network::{Answer, Card};
use crate::network_queue::{HEADER, MAX_DEPTH, PACKET};

const OWN: [u8; 6] = [2, 0, 0, 0, 0, 1];
const GROUP: [u8; 6] = [1, 0, 0x5e, 0, 0, 0xfb];
const ALL: [u8; 6] = [0xff; 6];

fn up(address: &[u8]) -> Request<'_> {
    Request::Up(UpRequest::default().with_address(Bytes(address)))
}

fn to(address: [u8; 6], len: usize) -> Vec<u8> {
    let mut packet = Vec::from(address);
    packet.resize(len, 0);
    packet
}

#[test]
fn a_card_comes_up_only_with_its_own_address() {
    let mut card = Card::new(OWN);
    assert!(!card.up() && !card.link().up);
    for (address, failure) in [
        (&[][..], Failure::Refused),
        (&OWN[..5], Failure::Refused),
        (&GROUP, Failure::Refused),
        (&ALL, Failure::Refused),
        (&[0; 6], Failure::Refused),
        (&[2, 0, 0, 0, 0, 2], Failure::Unsupported),
    ] {
        assert_eq!(card.answer(&up(address)), Answer::Failed(failure));
        assert!(!card.up());
    }
    let down = Request::Down(DownRequest::default());
    for (request, answer, is_up) in [
        (&down, Answer::Done, false),
        (&up(&OWN), Answer::Changed, true),
        (&up(&OWN), Answer::Done, true),
        (&down, Answer::Changed, false),
    ] {
        assert_eq!(card.answer(request), answer);
        let link = card.answer(&Request::Link(LinkRequest::default()));
        assert_eq!(link, Answer::Link(card.link()));
        assert_eq!((card.up(), card.link().up), (is_up, is_up));
    }
}

#[test]
fn a_client_gets_only_the_packets_it_wants_and_none_with_the_link_down() {
    let mut card = Card::new(OWN);
    let other = [2, 0, 0, 0, 0, 2];
    let wanted = |card: &Card| [OWN, ALL, GROUP, other].map(|address| card.wants(&to(address, 60)));
    let groups = |groups, every| {
        Request::Groups(
            GroupsRequest::default()
                .with_groups(Bytes(groups))
                .with_every(every),
        )
    };
    let all = |on| Request::All(AllRequest::default().with_on(on));
    assert_eq!(wanted(&card), [false; 4]);
    for (request, answer, wants) in [
        (up(&OWN), Answer::Changed, [true, true, false, false]),
        (
            groups(&GROUP, false),
            Answer::Done,
            [true, true, true, false],
        ),
        (
            groups(&OWN, false),
            Answer::Failed(Failure::Refused),
            [true, true, true, false],
        ),
        (
            groups(&GROUP[..5], true),
            Answer::Failed(Failure::Refused),
            [true, true, true, false],
        ),
        (groups(&[], false), Answer::Done, [true, true, false, false]),
        (groups(&[], true), Answer::Done, [true, true, true, false]),
        (all(true), Answer::Done, [true; 4]),
        (all(false), Answer::Done, [true, true, true, false]),
    ] {
        assert_eq!(card.answer(&request), answer, "{request:?}");
        assert_eq!(wanted(&card), wants, "{request:?}");
    }
    for (len, wants) in [
        (6, false),
        (HEADER - 1, false),
        (HEADER, true),
        (PACKET, true),
        (PACKET + 1, false),
    ] {
        assert_eq!(card.wants(&to(OWN, len)), wants, "{len}");
    }
    assert!(!card.wants(&[]));
}

#[test]
fn a_queue_is_opened_only_as_the_card_can_serve_it() {
    let mut card = Card::new(OWN);
    let open = |kind, depth, size| {
        OpenRequest::default()
            .with_kind(kind)
            .with_depth(depth)
            .with_size(size)
    };
    let (send, receive) = (open(Kind::Send, 1, 0), open(Kind::Receive, MAX_DEPTH, 2048));
    for good in [send, receive] {
        assert_eq!(card.answer(&Request::Open(good)), Answer::Open(good));
    }
    for (bad, failure) in [
        (send.with_depth(0), Failure::Refused),
        (send.with_depth(MAX_DEPTH + 1), Failure::Refused),
        (send.with_depth(u32::MAX), Failure::Refused),
        (send.with_size(64), Failure::Refused),
        (receive.with_size(0), Failure::Refused),
        (receive.with_headers(64), Failure::Refused),
        (receive.with_offloads(Offloads::SPLIT), Failure::Unsupported),
    ] {
        let answer = card.answer(&Request::Open(bad));
        assert_eq!(answer, Answer::Failed(failure), "{bad:?}");
    }
    for request in [
        Request::Spread(SpreadRequest::default()),
        Request::Steer(SteerRequest::default()),
        Request::Forget(ForgetRequest::default()),
    ] {
        assert_eq!(card.answer(&request), Answer::Failed(Failure::Unsupported));
    }
}

#[test]
fn a_card_says_what_it_takes() {
    let mut card = Card::new(OWN);
    let describe = Request::Describe(DescribeRequest::default());
    assert_eq!(card.answer(&describe), Answer::Described);
    let told = card.describe();
    assert_eq!(told.maker.0, OWN);
    assert_eq!(
        (told.most, told.largest, told.depth),
        (1500, 1500, MAX_DEPTH)
    );
    assert_eq!((told.step, told.align), (64, 64));
    assert_eq!((told.senders, told.receivers), (1, 1));
    assert_eq!((told.key, told.table, told.rules), (0, 0, 0));
    assert_eq!(told.offloads, Offloads::default());
}
