//! Every request and event of every protocol, built from the input by the
//! code the IDL generates, at levels 0 to 2: each must encode, decode back
//! and encode again to the same bytes and handles.
#![no_main]

use adkos_protocols::every_protocol;
use adkos_wire::arbitrary::{Arbitrary, Source};
use adkos_wire::{Header, MAX_HANDLES, MAX_MESSAGE};
use libfuzzer_sys::fuzz_target;

macro_rules! one_message {
    ($source:expr, $level:expr, [$($request:ident,)*], [$($event:ident,)*], [$($reply:ident,)*], [$($record:ident,)*]) => {{
        let messages = [$(stringify!($request),)* $(stringify!($event),)*].len();
        let chosen = $source.below(messages);
        let mut index = 0;
        $(
            if index == chosen && $level >= adkos_protocols::$request::SINCE {
                use adkos_protocols::$request::Request;
                let request = Request::arbitrary($source, $level);
                let mut first = [0; MAX_MESSAGE];
                let mut handles = [0; MAX_HANDLES];
                let (len, count) = request
                    .encode(7, $level, &mut first, &mut handles)
                    .expect("a generated request encodes");
                let (header, body) = Header::decode(&first[..len]).expect("its header decodes");
                let decoded = Request::decode(&header, body, &handles[..count], $level)
                    .expect("an encoded request decodes");
                let mut again = [0; MAX_MESSAGE];
                let mut sent = [0; MAX_HANDLES];
                let encoded = decoded.encode(7, $level, &mut again, &mut sent);
                assert_eq!(encoded, Ok((len, count)));
                assert_eq!(first[..len], again[..len]);
                assert_eq!(handles[..count], sent[..count]);
            }
            index += 1;
        )*
        $(
            if index == chosen && $level >= adkos_protocols::$event::SINCE {
                use adkos_protocols::$event::Event;
                let event = Event::arbitrary($source, $level);
                let mut first = [0; MAX_MESSAGE];
                let mut handles = [0; MAX_HANDLES];
                let (len, count) = event
                    .encode($level, &mut first, &mut handles)
                    .expect("a generated event encodes");
                let (header, body) = Header::decode(&first[..len]).expect("its header decodes");
                let decoded = Event::decode(&header, body, &handles[..count], $level)
                    .expect("an encoded event decodes");
                let mut again = [0; MAX_MESSAGE];
                let mut sent = [0; MAX_HANDLES];
                let encoded = decoded.encode($level, &mut again, &mut sent);
                assert_eq!(encoded, Ok((len, count)));
                assert_eq!(first[..len], again[..len]);
                assert_eq!(handles[..count], sent[..count]);
            }
            index += 1;
        )*
        assert_eq!(index, messages, "every message has its turn");
    }};
}

fuzz_target!(|data: &[u8]| {
    let mut source = Source::new(data);
    let level = u32::try_from(source.below(3)).unwrap_or(0);
    every_protocol!(one_message, &mut source, level);
});
