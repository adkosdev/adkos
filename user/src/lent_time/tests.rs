use alloc::vec::Vec;

use adkos_protocols::time::{Failure, NowRequest, NowResponse, Request, SINCE, ZonesRequest};
use adkos_wire::control::{HELLO, Hello, Welcome};
use adkos_wire::{self as wire, status};

use super::*;
use crate::lending::tests::{ASKED, FIRST, Shell};

fn told() -> Reading {
    Reading::default().with_nanoseconds(5).with_at(3)
}

fn opened(shell: &Shell) -> LentTime {
    let (lent, given) = LentTime::open(&shell).unwrap();
    assert_eq!((lent.channel(), given), (FIRST, FIRST + 1));
    lent
}

fn asks(request: Request, transaction: u32) -> Vec<u8> {
    let mut bytes = [0; MAX_MESSAGE];
    let (len, _) = request
        .encode(transaction, SINCE, &mut bytes, &mut [])
        .unwrap();
    Vec::from(&bytes[..len])
}

#[test]
fn a_program_is_told_what_the_time_service_tells() {
    let shell = Shell {
        time: Some(told()),
        ..Shell::default()
    };
    let mut lent = opened(&shell);
    for _ in 0..2 {
        let now = asks(Request::Now(NowRequest::default()), ASKED);
        lent.serve(&&shell, &now);
        let (header, body, _) = shell.answer(Some(FIRST));
        assert_eq!(header.kind, Kind::Response);
        let now: NowResponse = wire::decode(&body, &[], SINCE).unwrap();
        assert_eq!(now.reading, told());
    }
    let zones = asks(Request::Zones(ZonesRequest::default()), ASKED);
    lent.serve(&&shell, &zones);
    let (header, body, _) = shell.answer(Some(FIRST));
    let code: u32 = wire::decode(&body, &[], 0).unwrap();
    assert_eq!((header.kind, code), (Kind::Error, Failure::NoZones.value()));
}

#[test]
fn there_is_no_channel_without_a_time_or_room() {
    let shell = Shell::default();
    assert!(LentTime::open(&&shell).is_none());
    assert_eq!(shell.made.get(), 0);
    let shell = Shell {
        time: Some(told()),
        ..Shell::default()
    };
    shell.full.set(true);
    assert!(LentTime::open(&&shell).is_none());
}

#[test]
fn it_agrees_on_a_level_and_refuses_the_rest_in_silence() {
    let shell = Shell {
        time: Some(told()),
        ..Shell::default()
    };
    let mut lent = opened(&shell);
    let now = asks(Request::Now(NowRequest::default()), ASKED);
    let (header, _) = Header::decode(&now).unwrap();
    for header in [
        Header {
            kind: Kind::Response,
            ..header
        },
        Header {
            protocol: time::PROTOCOL + 1,
            ..header
        },
        Header {
            transaction: 0,
            ..header
        },
    ] {
        lent.serve(&&shell, &header.encode());
    }
    lent.serve(&&shell, b"");
    assert!(shell.sent.borrow().is_empty());

    let mut bytes = [0; 64];
    let (len, _) = wire::encode(&Hello::default(), 0, &mut bytes, &mut []).unwrap();
    let hello = Header {
        method: HELLO,
        ..header
    };
    let mut lent = LentTime {
        session: Session::default(),
        ..lent
    };
    lent.serve(&&shell, &[&hello.encode()[..], &bytes[..len]].concat());
    let (_, body, _) = shell.answer(Some(FIRST));
    let welcome: Welcome = wire::decode(&body, &[], 0).unwrap();
    assert_eq!(welcome.level, SINCE);

    let unknown = Header {
        method: 99,
        ..header
    };
    lent.serve(&&shell, &unknown.encode());
    let (_, body, _) = shell.answer(Some(FIRST));
    let code: u32 = wire::decode(&body, &[], 0).unwrap();
    assert_eq!(code, status::UNKNOWN_METHOD);
}
