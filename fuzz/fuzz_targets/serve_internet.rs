//! Requests for sockets and on sockets built by the IDL's generated code, from
//! four owners with the limits `net` grants, answered by the code `net` runs
//! over a stack with a lease, between frames from the network and the passing of
//! time. Nothing may panic, every answer must encode, each socket has a port of
//! its own, no owner has more than its grant, and at the end every loan is
//! back.
#![no_main]

use adkos_net::peer::leased;
use adkos_net::{FRAME, Limit, Owner};
use adkos_protocols::{internet, udp};
use adkos_serve::directory::Pairs;
use adkos_serve::internet::{Link, Opener, Service, Sockets};
use adkos_wire::arbitrary::{Arbitrary, Source};
use adkos_wire::{Header, Kind, MAX_MESSAGE};
use libfuzzer_sys::fuzz_target;

const OWNERS: Owner = 4;
const GRANT: Limit = Limit::new(4, 4);

#[derive(Default)]
struct Out(u64);

impl Pairs for Out {
    fn pair(&mut self) -> Option<[u64; 2]> {
        self.0 += 2;
        (!self.0.is_multiple_of(16)).then_some([self.0, self.0 + 1])
    }

    fn close(&mut self, _end: u64) {}
}

impl Link for Out {
    fn send(&mut self, frame: &[u8]) {
        assert!((1..=FRAME).contains(&frame.len()));
    }
}

fn header(protocol: u32, method: u32) -> Header {
    Header {
        kind: Kind::Request,
        protocol,
        method,
        transaction: 1,
    }
}

fuzz_target!(|data: &[u8]| {
    let mut source = Source::new(data);
    let mut stack = leased(GRANT);
    let mut sockets = Sockets::new();
    let mut out = Out::default();
    let mut issued = 100;
    let mut now = 0;
    let (mut bytes, mut handles) = ([0; MAX_MESSAGE], [0; 1]);
    while !source.is_empty() {
        let step = source.below(8);
        let nth = source.below(sockets.len().max(1));
        let channel = sockets.keys().copied().nth(nth);
        if step == 0 {
            let frame = source.bytes(FRAME);
            let _ = stack.receive(frame, &mut [0; FRAME]);
            continue;
        }
        if step == 1 {
            now += u64::from(u16::arbitrary(&mut source, 0));
            let takes = bool::arbitrary(&mut source, 0);
            for socket in sockets.values_mut() {
                socket.tell(&stack, now, || takes);
            }
            continue;
        }
        let mut service = Service {
            stack: &mut stack,
            sockets: &mut sockets,
            pairs: &mut out,
            now,
        };
        match (step, channel) {
            (2, Some(channel)) => service.close(channel),
            (3, _) => {
                let owner = Owner::try_from(source.below(usize::from(OWNERS))).unwrap_or(0);
                let port = u16::arbitrary(&mut source, 0);
                if bool::arbitrary(&mut source, 0) {
                    service.stack.bind(owner, port);
                } else {
                    service.stack.unbind(owner, port);
                }
            }
            (4.., Some(channel)) => {
                let request = udp::Request::arbitrary(&mut source, udp::SINCE);
                let asked = (&header(udp::PROTOCOL, request.method()), &request);
                let answer = service.answer_udp(channel, asked, (udp::SINCE, &mut bytes));
                assert!(answer.is_ok(), "{request:?} has no answer");
            }
            _ => {
                issued += 1;
                let owner = Owner::try_from(source.below(usize::from(OWNERS))).unwrap_or(0);
                let opener = Opener {
                    owner,
                    socket: issued,
                    seed: u32::arbitrary(&mut source, 0),
                };
                let request = internet::Request::arbitrary(&mut source, internet::SINCE);
                let asked = (&header(internet::PROTOCOL, request.method()), &request);
                let into = (internet::SINCE, &mut bytes[..], &mut handles[..]);
                let answer = service.answer(opener, asked, into);
                assert!(answer.is_ok(), "{request:?} has no answer");
            }
        }
    }
    let open: Vec<u64> = sockets.keys().copied().collect();
    assert!(open.len() <= usize::from(OWNERS) * usize::from(GRANT.ports));
    for channel in open {
        let mut service = Service {
            stack: &mut stack,
            sockets: &mut sockets,
            pairs: &mut out,
            now,
        };
        service.close(channel);
    }
    for owner in 0..OWNERS {
        assert_eq!(stack.limit(owner), GRANT, "a loan did not come back");
    }
});
