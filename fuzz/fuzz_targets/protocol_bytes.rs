//! Any bytes as the body of a request, an event or a reply (a response or an
//! error) of any protocol, at levels 0 to 3, the way a hostile peer sends
//! them: whatever the code the IDL generates decodes must encode back to
//! exactly the same header, bytes and handles. So must a record of any format,
//! which has no header and no handles. The first bytes choose the
//! protocol and message, the level and kind of reply, the method and how
//! many handles come with it.
#![no_main]

use adkos_protocols::every_protocol;
use adkos_wire::{Header, Kind, MAX_BODY, MAX_HANDLES, MAX_MESSAGE};
use libfuzzer_sys::fuzz_target;

const HANDLES: [u64; MAX_HANDLES] = [
    11, 22, 33, 44, 55, 66, 77, 88, 99, 110, 121, 132, 143, 154, 165, 176,
];
const TRANSACTION: u32 = 7;

/// What the first four bytes of the input choose.
struct Message<'a> {
    chosen: usize,
    level: u32,
    answer: Kind,
    method: u32,
    handles: &'a [u64],
    body: &'a [u8],
}

impl<'a> Message<'a> {
    fn new(data: &'a [u8]) -> Option<Self> {
        let ([chosen, level, method, handles], body) = data.split_first_chunk::<4>()?;
        Some(Self {
            chosen: usize::from(*chosen),
            level: u32::from(level & 3),
            answer: if level & 4 == 0 {
                Kind::Response
            } else {
                Kind::Error
            },
            method: u32::from(*method),
            handles: &HANDLES[..usize::from(*handles) % (MAX_HANDLES + 1)],
            body,
        })
    }

    fn header(&self, kind: Kind, protocol: u32) -> Header {
        let transaction = if kind == Kind::Event { 0 } else { TRANSACTION };
        Header {
            kind,
            protocol,
            method: self.method,
            transaction,
        }
    }

    /// Checks that what was written from the decoded message is this message.
    fn assert_written_back(
        &self,
        header: Header,
        written: Result<(usize, usize), adkos_wire::Error>,
        bytes: &[u8],
        sent: &[u64],
    ) {
        let (len, count) = written.expect("a decoded message encodes again");
        let (again, body) = Header::decode(&bytes[..len]).expect("its header decodes");
        assert_eq!(again, header);
        assert_eq!(body, self.body);
        assert_eq!(&sent[..count], self.handles);
    }
}

macro_rules! every_message {
    ($message:expr, [$($request:ident,)*], [$($event:ident,)*], [$($reply:ident,)*], [$($record:ident,)*]) => {{
        let message = $message;
        let messages = [$(stringify!($request),)* $(stringify!($event),)* $(stringify!($reply),)* $(stringify!($record),)*].len();
        assert!(messages <= 256, "one byte chooses the message");
        let chosen = message.chosen % messages;
        let mut index = 0;
        let mut bytes = [0; MAX_MESSAGE];
        let mut sent = [0; MAX_HANDLES];
        $(
            if index == chosen {
                let header = message.header(Kind::Request, adkos_protocols::$request::PROTOCOL);
                if let Ok(request) = adkos_protocols::$request::Request::decode(&header, message.body, message.handles, message.level) {
                    let written = request.encode(TRANSACTION, message.level, &mut bytes, &mut sent);
                    message.assert_written_back(header, written, &bytes, &sent);
                }
            }
            index += 1;
        )*
        $(
            if index == chosen {
                let header = message.header(Kind::Event, adkos_protocols::$event::PROTOCOL);
                if let Ok(event) = adkos_protocols::$event::Event::decode(&header, message.body, message.handles, message.level) {
                    let written = event.encode(message.level, &mut bytes, &mut sent);
                    message.assert_written_back(header, written, &bytes, &sent);
                }
            }
            index += 1;
        )*
        $(
            if index == chosen {
                let header = message.header(message.answer, adkos_protocols::$reply::PROTOCOL);
                if let Some(written) = adkos_protocols::$reply::reply_again(&header, message.body, message.handles, message.level, &mut bytes, &mut sent) {
                    message.assert_written_back(header, written, &bytes, &sent);
                }
            }
            index += 1;
        )*
        $(
            if index == chosen {
                let record = message.method as usize % adkos_protocols::$record::RECORDS;
                if let Some(written) = adkos_protocols::$record::record_again(record, message.body, message.level, &mut bytes) {
                    let len = written.expect("a decoded record encodes again");
                    assert_eq!(&bytes[..len], message.body);
                }
            }
            index += 1;
        )*
        assert_eq!(index, messages, "every message has its turn");
    }};
}

fuzz_target!(|data: &[u8]| {
    let Some(message) = Message::new(data) else {
        return;
    };
    if message.body.len() > MAX_BODY {
        return;
    }
    every_protocol!(every_message, &message);
});
