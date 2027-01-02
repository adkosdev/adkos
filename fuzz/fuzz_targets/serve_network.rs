//! A run of `network` requests built by the IDL's generated code, answered by
//! the drivers' shared code, and packets that a card receives among them. The
//! client gets a packet exactly when what it asked for before says so.
#![no_main]

use adkos_protocols::network::{Failure, Kind, Offloads, Request, SINCE};
use adkos_serve::network::{Answer, Card};
use adkos_serve::network_queue::{MAX_DEPTH, PACKET};
use adkos_wire::Bytes;
use adkos_wire::arbitrary::{Arbitrary, Source};
use libfuzzer_sys::fuzz_target;

const MAKER: [u8; 6] = [2, 0, 0, 0, 0, 1];

/// What the client asked for.
#[derive(Default)]
struct Asked {
    up: bool,
    groups: Vec<u8>,
    every: bool,
    all: bool,
}

impl Asked {
    fn wants(&self, packet: &[u8]) -> bool {
        let Some(to) = packet.get(..6) else {
            return false;
        };
        let group = to[0] % 2 == 1;
        let listed = to == [0xff; 6] || self.groups.chunks(6).any(|group| group == to);
        self.up
            && (14..=PACKET).contains(&packet.len())
            && (self.all || to == MAKER || (group && (self.every || listed)))
    }
}

fuzz_target!(|data: &[u8]| {
    let mut source = Source::new(data);
    let (mut card, mut asked) = (Card::new(MAKER), Asked::default());
    let addresses = [
        MAKER,
        [0xff; 6],
        [0; 6],
        [1, 0, 94, 0, 0, 1],
        [1, 0, 94, 0, 0, 2],
        [2, 0, 0, 0, 0, 2],
    ];
    while !source.is_empty() {
        let mut packet = vec![0; source.below(2 * PACKET)];
        let to = addresses[source.below(addresses.len())];
        for (byte, from) in packet.iter_mut().zip(to) {
            *byte = from;
        }
        assert_eq!(card.wants(&packet), asked.wants(&packet));
        let several = [addresses[source.below(6)], addresses[source.below(6)]].concat();
        let near = source.below(4) != 0;
        let request = match Request::arbitrary(&mut source, SINCE) {
            Request::Up(up) if near => Request::Up(up.with_address(Bytes(&to))),
            Request::Groups(groups) if near => Request::Groups(groups.with_groups(Bytes(&several))),
            Request::Open(open) if near => Request::Open(
                open.with_offloads(Offloads::default())
                    .with_headers(0)
                    .with_depth(source.below(40) as u32),
            ),
            other => other,
        };
        let answer = card.answer(&request);
        let was = asked.up;
        match request {
            Request::Describe(_) => assert_eq!(answer, Answer::Described),
            Request::Link(_) => assert!(matches!(answer, Answer::Link(link) if link.up == was)),
            Request::Up(up) if up.address.0 == MAKER => asked.up = true,
            Request::Up(_) => assert!(matches!(answer, Answer::Failed(_))),
            Request::Down(_) => asked.up = false,
            Request::Groups(list) => {
                let list_is_right = list.groups.0.len().is_multiple_of(6)
                    && list.groups.0.chunks(6).all(|group| group[0] % 2 == 1);
                if list_is_right {
                    asked.groups = list.groups.0.to_vec();
                    asked.every = list.every;
                }
                assert_eq!(answer == Answer::Done, list_is_right);
            }
            Request::All(all) => asked.all = all.on,
            Request::Open(open) => {
                let right = open.offloads == Offloads::default()
                    && open.headers == 0
                    && (1..=MAX_DEPTH).contains(&open.depth)
                    && (open.kind == Kind::Send) == (open.size == 0);
                assert_eq!(answer == Answer::Open(open), right);
            }
            _ => assert_eq!(answer, Answer::Failed(Failure::Unsupported)),
        }
        assert_eq!(answer == Answer::Changed, was != asked.up);
        assert_eq!(card.up(), asked.up);
    }
});
