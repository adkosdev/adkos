//! Any run of requests, each a method and a body, sent to a session of a
//! registry protocol or of a third-party one: a third-party server serves
//! nothing before a `hello` with its name, nothing is served below the floor, and the first level fixed never
//! changes.
#![no_main]

use adkos_wire::control::{Accepted, HELLO, Session, Speaks};
use libfuzzer_sys::fuzz_target;

const NAME: &str = "dev.adkos.example.greeter";

fuzz_target!(|data: &[u8]| {
    let Some((&first, mut rest)) = data.split_first() else {
        return;
    };
    let speaks = Speaks {
        name: (first & 1 == 1).then_some(NAME),
        first: 1,
        floor: u32::from(first >> 4 & 3),
        max: u32::from(first >> 1 & 7),
    };
    let mut session = Session::default();
    let mut fixed = None;
    while let Some((&len, tail)) = rest.split_first() {
        let (body, next) = tail.split_at(usize::from(len >> 1).min(tail.len()));
        rest = next;
        let method = if len & 1 == 1 { HELLO } else { 7 };
        let level = match session.accept(method, body, speaks) {
            Accepted::Serve(level) => {
                assert!(
                    fixed.is_some() || speaks.name.is_none(),
                    "served before a named hello"
                );
                level
            }
            Accepted::Hello(Ok(welcome)) => {
                assert_eq!(fixed, None, "a second hello agreed");
                welcome.level
            }
            Accepted::Hello(Err(_)) => continue,
        };
        assert!(level >= speaks.floor, "served below the floor");
        assert_eq!(*fixed.get_or_insert(level), level, "the level changed");
    }
});
