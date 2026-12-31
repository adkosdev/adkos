//! Any request to the time service, answered by the code it runs from any
//! firmware clock, and the dates that a client reckons from any reading. Every
//! answer must encode and decode, nothing may panic, and a clock that goes on
//! never takes a date back.
#![no_main]

use adkos_bootinfo::Clock;
use adkos_protocols::time::{self, NowResponse, Reading, SINCE};
use adkos_serve::time::{answer, kept};
use adkos_user::time::Dates;
use adkos_wire::arbitrary::{Arbitrary, Source};
use adkos_wire::{Header, Kind, MAX_MESSAGE, reply};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let mut source = Source::new(data);
    let started = Clock::from_digits(source.u64()).and_then(Clock::nanoseconds);
    let told = kept(started);
    assert!(told.nanoseconds >= started.unwrap_or(0));
    let header = Header {
        kind: Kind::Request,
        protocol: time::PROTOCOL,
        method: source.below(5) as u32,
        transaction: 1,
    };
    let reading = Reading::arbitrary(&mut source, SINCE);
    let clocks = [source.u64(), source.u64()];
    for reading in [told, reading] {
        let [first, last] = [clocks[0].min(clocks[1]), clocks[0].max(clocks[1])];
        let dates = Dates(reading);
        assert!(dates.at(first) <= dates.at(last) || reading.rate < -1_000_000_000);
    }
    let len = source.below(9);
    let body: Vec<u8> = (0..len).map(|_| source.below(256) as u8).collect();
    let mut bytes = [0; MAX_MESSAGE];
    let len = answer(told, (&header, &body), (SINCE, &mut bytes)).expect("every answer fits");
    let (header, body) = Header::decode(&bytes[..len]).expect("the answer has a header");
    let now = reply::<NowResponse>(&header, body, &[], SINCE).expect("it decodes");
    assert!(now.is_err() || now.is_ok_and(|now| now.reading == told));
});
