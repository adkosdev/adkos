//! Socket requests built by the IDL's generated code, from four owners with
//! the limits `net` grants, answered by the code `net` runs over a stack
//! with a lease, between frames from the network and the passing of time.
//! Nothing may panic, and every answer must encode.
#![no_main]

use adkos_net::peer::leased;
use adkos_net::{FRAME, Limit, Owner};
use adkos_protocols::socket::{self, Request, SINCE};
use adkos_serve::socket::{encode, handle, ready};
use adkos_wire::arbitrary::{Arbitrary, Source};
use adkos_wire::{Header, Kind, MAX_MESSAGE};
use libfuzzer_sys::fuzz_target;

const OWNERS: Owner = 4;

fuzz_target!(|data: &[u8]| {
    let mut source = Source::new(data);
    let mut stack = leased(Limit::NONE);
    let mut out = [0; FRAME];
    assert!(stack.lease().is_some(), "the stack has a lease");
    let grants = [Limit::new(4, 4), Limit::new(16, 32)];
    for owner in 0..OWNERS {
        stack.grant(owner, grants[usize::from(owner) % 2]);
    }
    let mut now = 0;
    while !source.is_empty() {
        match source.below(8) {
            0 => {
                let frame = source.bytes(FRAME);
                let _ = stack.receive(frame, &mut out);
            }
            1 => {
                now += u64::from(u16::arbitrary(&mut source, SINCE));
                let _ = stack.tick(now, &mut out);
            }
            _ => {
                let owner = Owner::try_from(source.below(usize::from(OWNERS))).unwrap_or(0);
                let request = Request::arbitrary(&mut source, SINCE);
                let mut data = [0; socket::MAX_DATA];
                let mut frame = 0;
                let answer = handle(
                    (&mut stack, owner),
                    &request,
                    &mut data,
                    (&mut out, &mut frame),
                );
                assert!(frame <= FRAME);
                let _ = ready(&answer);
                let header = Header {
                    kind: Kind::Request,
                    protocol: socket::PROTOCOL,
                    method: request.method(),
                    transaction: 1,
                };
                let mut bytes = [0; MAX_MESSAGE];
                let answer = answer.map_err(socket::Failure::value);
                assert!(
                    encode(&header, answer, (socket::SINCE, &mut bytes)).is_ok(),
                    "{request:?} answered {answer:?}"
                );
            }
        }
    }
});
