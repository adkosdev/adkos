#![allow(
    deprecated,
    reason = "the sample deprecates items to test the generator"
)]

mod accelerators;
mod accessibility;
mod buses;
mod classes;
mod devices;
mod displays;
mod files;
mod internet;
mod launches;
mod limits;
mod networks;
mod sealed;
mod surfaces;
mod terminals;
mod time;
mod transfer;
mod videos;

extern crate std;

use adkos_wire::{
    Bytes, Error, HEADER_SIZE, Handle, Header, Kind as MessageKind, List, MAX_MESSAGE, REF_SIZE,
    Record, Ref, Text, Wire, decode, encode, record, reply,
};

use crate::{echo, greeter, sample, sample_document_1};

/// Encodes `value` at `level`, checks it decodes back equal, and returns the bytes.
fn round_trip<'a, T: Wire<'a> + PartialEq + core::fmt::Debug>(
    value: &T,
    level: u32,
    handles: &'a mut [u64; 4],
    storage: &'a mut [u8; 512],
) -> &'a [u8] {
    let (len, count) = encode(value, level, storage, handles).unwrap();
    let bytes = &storage[..len];
    assert_eq!(
        decode::<T>(bytes, &handles[..count], level).as_ref(),
        Ok(value)
    );
    bytes
}

fn message(bytes: &[u8]) -> (Header, &[u8]) {
    Header::decode(bytes).unwrap()
}

#[test]
fn echo_requests_round_trip_with_their_handles() {
    let lend = echo::Request::Lend(echo::LendRequest {
        label: Text("console"),
        handle: Handle::new(42),
    });
    let mut bytes = [0; 64];
    let mut handles = [0; 2];
    let (len, count) = lend.encode(9, 0, &mut bytes, &mut handles).unwrap();
    assert_eq!((len, count), (HEADER_SIZE + 4 + 7 + 4, 1));
    assert_eq!(handles[0], 42);
    let (header, body) = message(&bytes[..len]);
    assert_eq!(
        header,
        Header {
            kind: MessageKind::Request,
            protocol: echo::PROTOCOL,
            method: echo::LEND,
            transaction: 9,
        }
    );
    assert_eq!(
        echo::Request::decode(&header, body, &handles[..1], 0),
        Ok(lend)
    );
    assert_eq!(
        echo::Request::decode(&header, body, &[], 0),
        Err(Error::Handle)
    );

    let ping = echo::Request::Ping(echo::PingRequest { round: 7 });
    assert_eq!(ping.method(), echo::PING);
    let (len, _) = ping.encode(10, 0, &mut bytes, &mut handles).unwrap();
    let (header, body) = message(&bytes[..len]);
    assert_eq!(echo::Request::decode(&header, body, &[], 0), Ok(ping));
    for wrong in [
        Header {
            protocol: 2,
            ..header
        },
        Header {
            kind: MessageKind::Event,
            ..header
        },
    ] {
        assert_eq!(
            echo::Request::decode(&wrong, body, &[], 0),
            Err(Error::Header)
        );
    }
    let unknown = Header {
        method: 5,
        ..header
    };
    assert_eq!(
        echo::Request::decode(&unknown, body, &[], 0),
        Err(Error::Method)
    );

    let response = Header {
        kind: MessageKind::Response,
        ..header
    };
    let mut storage = [0; 512];
    let mut handles = [0; 4];
    let body = round_trip(
        &echo::PingResponse { round: 7 },
        0,
        &mut handles,
        &mut storage,
    );
    assert_eq!(
        reply::<echo::PingResponse>(&response, body, &[], 0),
        Ok(Ok(echo::PingResponse { round: 7 }))
    );
    assert_eq!(echo::MAX_LABEL, 16);
    assert_eq!(echo::SINCE, 0);
}

fn entry(level: u32) -> sample::Entry<'static> {
    sample::Entry {
        name: Text("notes"),
        kind: sample::Kind::Directory,
        flags: sample::Flags::HIDDEN.union(sample::Flags::SYSTEM),
        size: 1 << 40,
        weight: if level >= 2 { 0.5 } else { 0.0 },
        origin: (level >= 2).then_some(sample::Point { x: -1, y: 2 }),
    }
}

#[test]
fn fields_added_later_are_left_out_below_their_level() {
    let mut storage = [0; 512];
    let mut handles = [0; 4];
    let old = round_trip(&entry(1), 1, &mut handles, &mut storage).len();
    assert_eq!(old, 4 + 5 + 1 + 2 + 8);
    let mut storage = [0; 512];
    let mut handles = [0; 4];
    let new = round_trip(&entry(2), 2, &mut handles, &mut storage).len();
    assert_eq!(new, old + 4 + 1 + 8);
}

#[test]
fn a_newer_value_sent_at_an_older_level_loses_only_what_that_level_lacks() {
    let mut bytes = [0; 64];
    let newer = sample::Entry {
        origin: None,
        ..entry(2)
    };
    let (len, _) = encode(&newer, 1, &mut bytes, &mut []).unwrap();
    assert_eq!(decode(&bytes[..len], &[], 1), Ok(entry(1)));
    assert_eq!(
        decode::<sample::Entry>(&bytes[..len], &[], 2),
        Err(Error::Short)
    );
}

#[test]
fn a_request_passed_on_at_an_older_level_is_refused_rather_than_widened() {
    let aim = |only| sample::Request::Aim(sample::AimRequest::default().with_only(only));
    let (mut bytes, mut handles) = ([0; MAX_MESSAGE], [0; 1]);
    for (only, passed_on) in [
        (None, Ok(())),
        (Some(false), Err(Error::Level)),
        (Some(true), Err(Error::Level)),
    ] {
        let (len, _) = aim(only).encode(7, 3, &mut bytes, &mut handles).unwrap();
        let (header, body) = Header::decode(&bytes[..len]).unwrap();
        let received = sample::Request::decode(&header, body, &[], 3).unwrap();
        assert_eq!(received, aim(only));
        let older = received.encode(8, 2, &mut [0; MAX_MESSAGE], &mut [0; 1]);
        assert_eq!(older.map(|_| ()), passed_on);
    }
}

#[test]
fn enum_members_and_bits_exist_only_from_their_level() {
    use sample::{Flags, Kind};
    assert_eq!(Kind::default(), Kind::File);
    for kind in [Kind::File, Kind::Directory, Kind::Link] {
        assert_eq!(Kind::from_value(kind.value()), Some(kind));
        let mut storage = [0; 512];
        let mut handles = [0; 4];
        round_trip(&kind, 2, &mut handles, &mut storage);
    }
    assert_eq!(Kind::from_value(2), None);
    assert_eq!(decode::<Kind>(&[2], &[], 2), Err(Error::Enum));
    assert_eq!(
        encode(&Kind::Link, 1, &mut [0; 1], &mut []),
        Err(Error::Level)
    );
    assert_eq!(decode::<Kind>(&[7], &[], 1), Err(Error::Enum));
    assert_eq!(decode::<Kind>(&[1], &[], 1), Ok(Kind::Directory));

    assert_eq!(Flags::ALL, Flags(0xB));
    assert!(Flags::ALL.contains(Flags::SEALED));
    assert!(!Flags::HIDDEN.contains(Flags::SYSTEM));
    assert_eq!(Flags::later(2), Flags::SEALED);
    assert_eq!(Flags::later(3), Flags::default());
    let mut storage = [0; 512];
    let mut handles = [0; 4];
    round_trip(&Flags::ALL, 3, &mut handles, &mut storage);
    assert_eq!(
        encode(&Flags::SEALED, 2, &mut [0; 2], &mut []),
        Err(Error::Enum)
    );
    assert_eq!(encode(&Flags(4), 3, &mut [0; 2], &mut []), Err(Error::Enum));
    assert_eq!(decode::<Flags>(&[8, 0], &[], 2), Err(Error::Enum));
    assert_eq!(decode::<Flags>(&[0, 1], &[], 3), Err(Error::Enum));
    assert_eq!(decode::<Flags>(&[3, 0], &[], 1), Ok(Flags(3)));

    for failure in [sample::Failure::Missing, sample::Failure::Denied] {
        assert_eq!(sample::Failure::from_value(failure.value()), Some(failure));
        let mut storage = [0; 512];
        let mut handles = [0; 4];
        round_trip(&failure, 1, &mut handles, &mut storage);
    }
    assert_eq!(sample::Failure::from_value(0), None);
}

#[test]
fn unions_carry_their_ordinal_and_reject_unknown_ones() {
    use sample::{Point, Shape, Target};
    assert_eq!(Target::default(), Target::Point(Point::default()));
    assert_eq!(Shape::default(), Shape::Dot(0));
    let targets = [
        Target::Point(Point { x: 3, y: -4 }),
        Target::Name(Text("home")),
        Target::Raw(Bytes(&[1, 2])),
    ];
    for target in targets {
        let mut storage = [0; 512];
        let mut handles = [0; 4];
        round_trip(&target, 2, &mut handles, &mut storage);
    }
    let mut storage = [0; 512];
    let mut handles = [0; 4];
    let bytes = round_trip(&Target::Raw(Bytes(&[9])), 2, &mut handles, &mut storage);
    assert_eq!(bytes, [5, 0, 0, 0, 1, 0, 0, 0, 9]);
    assert_eq!(decode::<Target>(bytes, &[], 1), Err(Error::Tag));
    assert_eq!(
        encode(&Target::Raw(Bytes(&[9])), 1, &mut [0; 16], &mut []),
        Err(Error::Level)
    );
    assert_eq!(decode::<Target>(&[3, 0, 0, 0], &[], 2), Err(Error::Tag));
    let mut storage = [0; 512];
    let mut handles = [0; 4];
    round_trip(&Shape::Dot(5), 1, &mut handles, &mut storage);
}

fn requests() -> [sample::Request<'static>; 5] {
    use sample::*;
    [
        Request::List(ListRequest {
            path: Text("/"),
            limit: 3,
        }),
        Request::Lend(LendRequest {
            memory: Handle::new(5),
            spare: None,
            other: Handle::new(7),
        }),
        Request::Lend(LendRequest {
            memory: Handle::new(5),
            spare: Some(Handle::new(6)),
            other: Handle::new(7),
        }),
        Request::Close(CloseRequest),
        Request::Aim(AimRequest {
            target: Target::Name(Text("x")),
            shape: Shape::Dot(1),
            scale: -2.5,
            ok: true,
            small: -3,
            mid: -300,
            big: i64::MIN,
            tiny: 65_535,
            only: None,
        }),
    ]
}

#[test]
fn every_request_decodes_back_by_its_ordinal() {
    for (transaction, request) in (1..).zip(requests()) {
        let mut bytes = [0; 256];
        let mut handles = [0; 4];
        let (len, count) = request
            .encode(transaction, 2, &mut bytes, &mut handles)
            .unwrap();
        let (header, body) = message(&bytes[..len]);
        assert_eq!(header.method, request.method());
        assert_eq!(header.transaction, transaction);
        assert_eq!(
            sample::Request::decode(&header, body, &handles[..count], 2),
            Ok(request)
        );
    }
    let [.., aim] = requests();
    assert_eq!(aim.encode(1, 1, &mut [0; 256], &mut []), Err(Error::Level));
    let mut bytes = [0; 256];
    let (len, _) = aim.encode(1, 2, &mut bytes, &mut []).unwrap();
    let (header, body) = message(&bytes[..len]);
    assert_eq!(
        sample::Request::decode(&header, body, &[], 1),
        Err(Error::Level),
        "level 1 is below the floor"
    );
    assert_eq!(
        [sample::LIST, sample::LEND, sample::CLOSE, sample::AIM],
        [1, 2, 3, 4]
    );
}

#[test]
fn responses_and_errors_come_back_to_the_caller() {
    let entries = List::from_slice(&[entry(2), entry(2)]).unwrap();
    let response = sample::ListResponse { entries };
    let mut storage = [0; 512];
    let mut handles = [0; 4];
    let body = round_trip(&response, 2, &mut handles, &mut storage);
    let header = Header {
        kind: MessageKind::Response,
        protocol: sample::PROTOCOL,
        method: sample::LIST,
        transaction: 1,
    };
    assert_eq!(reply(&header, body, &[], 2), Ok(Ok(response)));
    let failed = Header {
        kind: MessageKind::Error,
        ..header
    };
    let code = sample::Failure::Denied.value().to_le_bytes();
    let got = reply::<sample::ListResponse>(&failed, &code, &[], 2);
    assert_eq!(
        got.map(|result| result.map_err(sample::Failure::from_value)),
        Ok(Err(Some(sample::Failure::Denied)))
    );
    let mut storage = [0; 512];
    let mut handles = [0; 4];
    assert!(round_trip(&sample::AimResponse, 2, &mut handles, &mut storage).is_empty());
    assert_eq!(sample::MAX_ITEMS, 3);
    assert_eq!(sample::SINCE, 1);
}

#[test]
fn events_have_no_transaction_and_their_own_level() {
    use sample::{Event, MovedEvent, Point, RenamedEvent};
    let moved = Event::Moved(MovedEvent {
        to: Point { x: 1, y: 1 },
    });
    let renamed = Event::Renamed(RenamedEvent { name: Text("b") });
    for event in [moved, renamed] {
        let mut bytes = [0; 64];
        let (len, _) = event.encode(3, &mut bytes, &mut []).unwrap();
        let (header, body) = message(&bytes[..len]);
        assert_eq!((header.kind, header.transaction), (MessageKind::Event, 0));
        assert_eq!(header.method, event.method());
        assert_eq!(Event::decode(&header, body, &[], 3), Ok(event));
        let request = Header {
            kind: MessageKind::Request,
            ..header
        };
        assert_eq!(Event::decode(&request, body, &[], 3), Err(Error::Header));
    }
    assert_eq!(renamed.encode(2, &mut [0; 64], &mut []), Err(Error::Level));
    let mut bytes = [0; 64];
    let (len, _) = renamed.encode(3, &mut bytes, &mut []).unwrap();
    let (header, body) = message(&bytes[..len]);
    assert_eq!(Event::decode(&header, body, &[], 2), Err(Error::Method));
    assert_eq!([sample::MOVED, sample::RENAMED], [5, 6]);
}

#[test]
fn a_named_protocol_is_served_only_to_a_hello_with_its_name() {
    use adkos_wire::control::{Accepted, HELLO, Hello, Session, Welcome};

    let speaks = greeter::speaks::<{ greeter::SINCE }>();
    assert_eq!(speaks.name, Some(greeter::NAME));
    let newer = sample::speaks::<3>();
    assert_eq!(
        (newer.first, newer.floor, newer.max, newer.name),
        (1, 2, 3, None)
    );
    let hello = Hello {
        min: greeter::SINCE,
        max: greeter::SINCE,
        name: Some(Text(greeter::NAME)),
    };
    let (mut handles, mut storage) = ([0; 4], [0; 512]);
    let body = round_trip(&hello, 0, &mut handles, &mut storage);
    let mut session = Session::default();
    assert_eq!(
        session.accept(greeter::GREET, &[], speaks),
        Accepted::Hello(Err(adkos_wire::status::WRONG_PROTOCOL))
    );
    assert_eq!(
        session.accept(HELLO, body, speaks),
        Accepted::Hello(Ok(Welcome {
            level: greeter::SINCE
        }))
    );
    assert_eq!(
        session.accept(greeter::GREET, &[], speaks),
        Accepted::Serve(greeter::SINCE)
    );
    assert_eq!(greeter::PROTOCOL, adkos_wire::NAMED);
}

/// Stands for SHA-512 where only what it is given matters.
fn mixed(parts: [&[u8]; 3]) -> [u8; REF_SIZE] {
    let mut digest = [0_u8; REF_SIZE];
    for (at, byte) in parts.concat().iter().enumerate() {
        let slot = &mut digest[at % REF_SIZE];
        *slot = slot.rotate_left(3) ^ byte;
    }
    digest
}

fn written<'a, T: Wire<'a>>(record: &T, level: u32) -> std::vec::Vec<u8> {
    let mut bytes = [0; 512];
    let (len, _) = encode(record, level, &mut bytes, &mut []).unwrap();
    bytes[..len].to_vec()
}

#[test]
fn a_document_is_read_from_its_root_through_the_records_it_names() {
    use sample_document_1::{Kind, Origin, Page, Root, Seal, Size};
    let page = Page::default()
        .with_name(Text("one"))
        .with_size(Size::default().with_lines(3))
        .with_kind(Kind::Image);
    let page = written(&page, 2);
    let seal = written(&Seal::default().with_key(9), 2);
    let named = Ref::<Page<'static>>::of(2, &page, mixed).unwrap();
    let sealed = Ref::<Seal>::of(2, &seal, mixed).unwrap();
    let root = Root::default()
        .with_first(named)
        .with_pages(List::from_slice(&[named, named]).unwrap())
        .with_origin(Origin::Seal(sealed))
        .with_late(Some(named));
    let root = written(&root, 2);
    let root = record::<Root>(2, &root).unwrap();
    let first = root.first.read(2, &page, mixed).unwrap();
    assert_eq!((first.name, first.size.lines), (Text("one"), 3));
    let Origin::Seal(origin) = root.origin else {
        panic!("not a seal: {:?}", root.origin);
    };
    assert_eq!(origin.read(2, &seal, mixed).unwrap().key, 9);
    let mut other = page.clone();
    other[4] ^= 1;
    assert_eq!(named.read(2, &other, mixed), Err(Error::Digest));
    assert_eq!(named.read(1, &page, mixed), Err(Error::Digest));
    assert_eq!(
        Ref::<Seal>::default().read(2, &seal, mixed),
        Err::<Seal, _>(Error::Digest)
    );
}

#[test]
fn a_record_of_a_level_this_code_does_not_know_is_refused() {
    use sample_document_1::Seal;
    let seal = written(&Seal::default(), 1);
    assert_eq!(<Seal as Record>::LEVELS, 1..=2);
    for (level, read) in [
        (0, Err(Error::Level)),
        (1, Ok(Seal::default())),
        (2, Ok(Seal::default())),
        (3, Err(Error::Level)),
        (u32::MAX, Err(Error::Level)),
    ] {
        assert_eq!(record::<Seal>(level, &seal), read, "level {level}");
        let named = Ref::<Seal>::of(level, &seal, mixed);
        assert_eq!(named.is_ok(), read.is_ok(), "level {level}");
        let digest = mixed([Seal::DOMAIN, &level.to_le_bytes(), &seal]);
        let named = decode::<Ref<Seal>>(&digest, &[], 1).unwrap();
        assert_eq!(named.read(level, &seal, mixed), read, "level {level}");
    }
}

#[test]
fn a_record_keeps_nothing_back_that_its_level_lacks() {
    use sample_document_1::{Page, Root, Size};
    let named = Ref::<Page<'static>>::of(1, &written(&Page::default(), 1), mixed).unwrap();
    let mut bytes = [0; 512];
    let late = Root::default().with_late(Some(named));
    assert_eq!(encode(&late, 1, &mut bytes, &mut []), Err(Error::Level));
    let nested = Page::default().with_size(Size::default().with_lines(1));
    assert_eq!(encode(&nested, 1, &mut bytes, &mut []), Err(Error::Level));
    assert!(encode(&nested, 2, &mut bytes, &mut []).is_ok());
}

#[test]
fn a_changed_record_is_refused_or_encodes_back_to_the_same_bytes() {
    use sample_document_1::{Origin, Page, Root, Seal};
    let page = Ref::<Page<'static>>::of(2, &written(&Page::default(), 2), mixed).unwrap();
    let seal = Ref::<Seal>::of(2, &written(&Seal::default(), 2), mixed).unwrap();
    let root = Root::default()
        .with_pages(List::from_slice(&[page; 3]).unwrap())
        .with_seal(Some(seal))
        .with_origin(Origin::Seal(seal))
        .with_late(Some(page));
    let bytes = written(&root, 2);
    let reads_back = |bytes: &[u8]| {
        let read = record::<Root>(2, bytes).ok()?;
        assert_eq!(written(&read, 2), bytes);
        Some(read)
    };
    assert_eq!(reads_back(&bytes), Some(root));
    for at in 0..bytes.len() {
        assert_eq!(reads_back(&bytes[..at]), None, "cut at {at}");
        for bit in 0..8 {
            let mut changed = bytes.clone();
            changed[at] ^= 1 << bit;
            assert_ne!(reads_back(&changed), Some(root), "bit {bit} of byte {at}");
        }
    }
    let longer = [bytes.as_slice(), &[0]].concat();
    assert_eq!(reads_back(&longer), None, "a byte left over");
}

#[test]
fn the_digest_of_a_record_starts_with_its_format_and_struct() {
    use sample_document_1::{Page, Root, Seal};
    assert_eq!(
        [
            <Page<'static> as Record>::DOMAIN,
            Seal::DOMAIN,
            Root::DOMAIN
        ],
        [
            &b"adkos-record-1\0sample_document-1\0Page\0"[..],
            b"adkos-record-1\0sample_document-1\0Seal\0",
            b"adkos-record-1\0sample_document-1\0Root\0",
        ]
    );
}
