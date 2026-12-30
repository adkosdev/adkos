extern crate std;

use super::control::{Accepted, Hello, Session, Speaks, Welcome};
use super::*;

fn bytes_of<'a, T: Wire<'a>>(value: &T, level: u32) -> ([u8; 64], usize, [u64; 4], usize) {
    let mut bytes = [0; 64];
    let mut handles = [0; 4];
    let (len, count) = encode(value, level, &mut bytes, &mut handles).unwrap();
    (bytes, len, handles, count)
}

fn decode_as<'a, T: Wire<'a>>(_: &T, bytes: &'a [u8]) -> Result<T, Error> {
    decode(bytes, &[], 1)
}

/// A record of one byte.
struct Page;

impl Record for Page {
    type Value<'a> = u8;
    const DOMAIN: &'static [u8] = b"adkos-record-1\0demo-1\0Page\0";
    const LEVELS: RangeInclusive<u32> = 1..=0x0102;
}

#[test]
fn headers_round_trip_and_refuse_other_versions_and_kinds() {
    for kind in Kind::ALL {
        let header = Header {
            kind,
            protocol: 0x0102_0304,
            method: 7,
            transaction: 0xA0B0_C0D0,
        };
        let mut message = header.encode().to_vec();
        assert_eq!(
            message,
            [
                2, 0, kind as u8, 0, 4, 3, 2, 1, 7, 0, 0, 0, 0xD0, 0xC0, 0xB0, 0xA0
            ]
        );
        message.extend_from_slice(b"body");
        assert_eq!(Header::decode(&message), Ok((header, &b"body"[..])));
    }
    let good = Header {
        kind: Kind::Event,
        protocol: 1,
        method: 2,
        transaction: 0,
    }
    .encode();
    assert_eq!(Header::decode(&good[..15]), Err(Error::Short));
    for (at, value) in [(0, 1), (1, 1), (2, 4), (3, 1)] {
        let mut bad = good;
        bad[at] = value;
        assert_eq!(Header::decode(&bad), Err(Error::Header), "byte {at}");
    }
}

#[test]
fn numbers_are_little_endian_and_round_trip() {
    let (bytes, len, _, _) = bytes_of(&0x0102_0304_u32, 1);
    assert_eq!(&bytes[..len], [4, 3, 2, 1]);
    let (bytes, len, _, _) = bytes_of(&-2_i16, 1);
    assert_eq!(&bytes[..len], [0xFE, 0xFF]);
    let (bytes, len, _, _) = bytes_of(&1.5_f32, 1);
    assert_eq!(&bytes[..len], 1.5_f32.to_le_bytes());

    macro_rules! round_trip {
        ($($value:expr => $size:expr),*) => {$({
            let value = $value;
            let (bytes, len, _, _) = bytes_of(&value, 1);
            assert_eq!(len, $size);
            assert_eq!(decode(&bytes[..len], &[], 1), Ok(value));
            assert_eq!(decode_as(&value, &bytes[..len - 1]), Err(Error::Short));
        })*};
    }
    round_trip!(
        0xAB_u8 => 1, 0xABCD_u16 => 2, 0xDEAD_BEEF_u32 => 4, u64::MAX - 1 => 8,
        -1_i8 => 1, i16::MIN => 2, -7_i32 => 4, i64::MIN + 3 => 8,
        -0.25_f32 => 4, 1e300_f64 => 8, true => 1, false => 1
    );
}

#[test]
fn booleans_and_presence_bytes_are_only_zero_or_one() {
    assert_eq!(decode::<bool>(&[2], &[], 1), Err(Error::Bool));
    assert_eq!(decode::<Option<u8>>(&[2, 0], &[], 1), Err(Error::Tag));
    assert_eq!(decode::<Option<u8>>(&[0], &[], 1), Ok(None));
    assert_eq!(decode::<Option<u8>>(&[1, 9], &[], 1), Ok(Some(9)));
    assert_eq!(decode::<Option<u8>>(&[0, 9], &[], 1), Err(Error::Trailing));
    let (bytes, len, _, _) = bytes_of(&Some(5_u16), 1);
    assert_eq!(&bytes[..len], [1, 5, 0]);
    let (bytes, len, _, _) = bytes_of(&None::<u16>, 1);
    assert_eq!(&bytes[..len], [0]);
}

#[test]
fn refs_are_sixty_four_bytes_with_no_length() {
    let digest: [u8; REF_SIZE] = core::array::from_fn(|index| u8::try_from(index).unwrap());
    let mut bytes = [0; REF_SIZE + 1];
    assert_eq!(
        encode(&Ref::<Page>::new(digest), 1, &mut bytes, &mut []),
        Ok((REF_SIZE, 0))
    );
    assert_eq!(bytes[..REF_SIZE], digest);
    let decoded: Ref<Page> = decode(&bytes[..REF_SIZE], &[], 1).unwrap();
    assert_eq!(decoded.digest(), &digest);
    assert_eq!(decoded, Ref::new(digest));
    assert_ne!(decoded, Ref::default());
    #[expect(clippy::clone_on_copy, reason = "Clone is written by hand for any T")]
    let cloned = decoded.clone();
    assert_eq!(cloned, decoded);
    let text = std::format!("{decoded:?}");
    assert!(
        text.starts_with("Ref(000102") && text.ends_with("3e3f)"),
        "{text}"
    );
    assert_eq!(
        decode::<Ref<Page>>(&bytes[..REF_SIZE - 1], &[], 1),
        Err(Error::Short)
    );
    assert_eq!(decode::<Ref<Page>>(&bytes, &[], 1), Err(Error::Trailing));
    assert_eq!(
        encode(&Ref::<Page>::default(), 1, &mut [0; REF_SIZE - 1], &mut []),
        Err(Error::Full)
    );
}

#[test]
fn text_and_bytes_carry_their_length_and_respect_the_maximum() {
    let (bytes, len, _, _) = bytes_of(&Text::<4>("adk"), 1);
    assert_eq!(&bytes[..len], [3, 0, 0, 0, b'a', b'd', b'k']);
    assert_eq!(decode(&bytes[..len], &[], 1), Ok(Text::<4>("adk")));
    assert_eq!(decode::<Text<2>>(&bytes[..len], &[], 1), Err(Error::Long));
    assert_eq!(
        decode::<Text<4>>(&bytes[..len - 1], &[], 1),
        Err(Error::Short)
    );
    assert_eq!(
        decode::<Text<4>>(&[2, 0, 0, 0, 0xC3, 0x28], &[], 1),
        Err(Error::Utf8)
    );
    assert_eq!(
        encode(&Text::<2>("adk"), 1, &mut [0; 16], &mut []),
        Err(Error::Long)
    );
    let (bytes, len, _, _) = bytes_of(&Bytes::<8>(&[1, 2]), 1);
    assert_eq!(&bytes[..len], [2, 0, 0, 0, 1, 2]);
    assert_eq!(decode(&bytes[..len], &[], 1), Ok(Bytes::<8>(&[1, 2])));
    assert_eq!(decode::<Bytes<8>>(&[0xFF; 4], &[], 1), Err(Error::Long));
    assert_eq!(
        encode(&Bytes::<8>(&[0; 8]), 1, &mut [0; 11], &mut []),
        Err(Error::Full)
    );
}

#[test]
fn lists_keep_items_inline_up_to_their_maximum() {
    let list = List::<u16, 3>::from_slice(&[1, 2]).unwrap();
    assert_eq!(list.as_slice(), [1, 2]);
    assert!(List::<u16, 3>::from_slice(&[1, 2, 3, 4]).is_none());
    let (bytes, len, _, _) = bytes_of(&list, 1);
    assert_eq!(&bytes[..len], [2, 0, 0, 0, 1, 0, 2, 0]);
    assert_eq!(decode(&bytes[..len], &[], 1), Ok(list));
    assert_eq!(
        decode::<List<u16, 3>>(&[4, 0, 0, 0, 1, 0, 2, 0, 3, 0, 4, 0], &[], 1),
        Err(Error::Long)
    );
    assert_eq!(
        decode::<List<u16, 3>>(&[2, 0, 0, 0, 1, 0, 2], &[], 1),
        Err(Error::Short)
    );
    let mut grown = List::<u8, 2>::default();
    assert_eq!(grown.push(1), Ok(()));
    assert_eq!(grown.push(2), Ok(()));
    assert_eq!(grown.push(3), Err(3));
    assert_eq!(grown.as_slice(), [1, 2]);
    let texts = List::<Text<4>, 2>::from_slice(&[Text("a"), Text("bc")]).unwrap();
    let (bytes, len, _, _) = bytes_of(&texts, 1);
    assert_eq!(decode(&bytes[..len], &[], 1), Ok(texts));
}

struct Pair((Handle, Handle));
impl Wire<'_> for Pair {
    fn encode(&self, encoder: &mut Encoder<'_>) -> Result<(), Error> {
        self.0.0.encode(encoder)?;
        self.0.1.encode(encoder)
    }
    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, Error> {
        Ok(Self((Handle::decode(decoder)?, Handle::decode(decoder)?)))
    }
}

/// Indices count up in field order, so swapped ones are refused: a message
/// has only one encoding.
#[test]
fn handles_travel_as_indices_and_each_is_used_exactly_once() {
    let pair = (Handle::new(70), Handle::new(80));
    let (bytes, len, handles, count) = bytes_of(&Pair(pair), 1);
    assert_eq!(&bytes[..len], [0, 0, 0, 0, 1, 0, 0, 0]);
    assert_eq!(&handles[..count], [70, 80]);
    assert_eq!(
        decode::<Pair>(&bytes[..len], &[70, 80], 1).map(|p| p.0),
        Ok(pair)
    );
    assert_eq!(
        decode::<Pair>(&[1, 0, 0, 0, 0, 0, 0, 0], &[70, 80], 1).map(|_| ()),
        Err(Error::Handle)
    );
    assert_eq!(
        decode::<Pair>(&[0, 0, 0, 0, 0, 0, 0, 0], &[70, 80], 1).map(|_| ()),
        Err(Error::Handle)
    );
    assert_eq!(
        decode::<Pair>(&[0, 0, 0, 0, 2, 0, 0, 0], &[70, 80], 1).map(|_| ()),
        Err(Error::Handle)
    );
    assert_eq!(
        decode::<Handle>(&[16, 0, 0, 0], &[0; MAX_HANDLES], 1),
        Err(Error::Handle)
    );
    assert_eq!(
        decode::<Handle>(&[0, 0, 0, 0], &[5, 6], 1),
        Err(Error::UnusedHandle)
    );
    assert_eq!(decode::<u8>(&[0], &[5], 1), Err(Error::UnusedHandle));
    assert_eq!(
        decode::<u8>(&[0], &[0; MAX_HANDLES + 1], 1),
        Err(Error::TooManyHandles)
    );
    assert_eq!(
        decode::<Handle>(&[0xFF, 0xFF, 0xFF, 0xFF], &[5], 1),
        Err(Error::Handle)
    );
    assert_eq!(
        encode(&Pair(pair), 1, &mut [0; 16], &mut [0; 1]),
        Err(Error::TooManyHandles)
    );
    let mut handles = [0; 1];
    let mut bytes = [0; 2];
    let mut encoder = Encoder::new(&mut bytes, &mut handles, 1);
    assert_eq!(encoder.handle(9), Err(Error::Full));
    assert_eq!(encoder.finish(), (0, 0));
    assert_eq!(handles, [0]);
}

#[test]
fn an_encoder_never_writes_more_than_sixteen_handles() {
    assert_eq!(MAX_HANDLES, 16);
    let mut handles = [0; MAX_HANDLES + 1];
    let mut bytes = [0; 4 * (MAX_HANDLES + 1)];
    let mut encoder = Encoder::new(&mut bytes, &mut handles, 1);
    for handle in 0..16 {
        encoder.handle(handle).unwrap();
    }
    assert_eq!(encoder.handle(16), Err(Error::TooManyHandles));
    assert_eq!(encoder.finish(), (4 * 16, 16));
    let mut decoder = Decoder::new(&bytes[..4 * 16], &handles[..16], 1).unwrap();
    for handle in 0..16 {
        assert_eq!(decoder.handle(), Ok(handle));
    }
    assert_eq!(decoder.finish(), Ok(()));
}

#[test]
fn levels_are_required_explicitly() {
    let mut bytes = [0; 4];
    let encoder = Encoder::new(&mut bytes, &mut [], 3);
    assert_eq!(encoder.level(), 3);
    assert_eq!(encoder.require(3), Ok(()));
    assert_eq!(encoder.require(4), Err(Error::Level));
    let decoder = Decoder::new(&[], &[], 3).unwrap();
    assert_eq!(decoder.level(), 3);
    assert_eq!(decoder.require(3), Ok(()));
    assert_eq!(decoder.require(4), Err(Error::Level));
}

#[test]
fn hello_agrees_on_the_highest_common_level() {
    let hello = Hello {
        min: 2,
        max: 5,
        name: None,
    };
    assert_eq!(hello.agree(1, 9), Some(Welcome { level: 5 }));
    assert_eq!(hello.agree(1, 3), Some(Welcome { level: 3 }));
    assert_eq!(hello.agree(5, 9), Some(Welcome { level: 5 }));
    assert_eq!(hello.agree(6, 9), None);
    assert_eq!(hello.agree(0, 1), None);
    let (bytes, len, _, _) = bytes_of(&hello, 0);
    assert_eq!(&bytes[..len], [2, 0, 0, 0, 5, 0, 0, 0, 0]);
    assert_eq!(decode(&bytes[..len], &[], 0), Ok(hello));
    let welcome = Welcome { level: 3 };
    let (bytes, len, _, _) = bytes_of(&welcome, 0);
    assert_eq!(decode(&bytes[..len], &[], 0), Ok(welcome));
}

const LEVELS: Speaks<'static> = levels(1, 3);

/// A protocol of the registry whose every level is safe.
const fn levels(first: u32, max: u32) -> Speaks<'static> {
    Speaks {
        first,
        floor: first,
        max,
        name: None,
    }
}

#[test]
fn a_level_below_the_floor_is_never_served() {
    let speaks = Speaks {
        floor: 2,
        ..levels(1, 3)
    };
    let mut session = Session::default();
    let unsupported = Accepted::Hello(Err(status::UNSUPPORTED));
    assert_eq!(session.accept(7, &[], speaks), unsupported);
    assert_eq!(session.speak(speaks), Err(status::UNSUPPORTED));
    for (min, max, agreed) in [(1, 1, None), (0, 1, None), (1, 2, Some(2)), (1, 9, Some(3))] {
        let mut session = session;
        let hello = Hello {
            min,
            max,
            name: None,
        };
        let (bytes, len, _, _) = bytes_of(&hello, 0);
        assert_eq!(
            session.accept(control::HELLO, &bytes[..len], speaks),
            agreed.map_or(unsupported, |level| Accepted::Hello(Ok(Welcome { level })))
        );
        let next = agreed.map_or(unsupported, Accepted::Serve);
        assert_eq!(session.accept(7, &[], speaks), next);
    }
}

#[test]
fn the_first_request_fixes_the_level_of_a_channel() {
    let hello = |min, max| {
        let (bytes, len, _, _) = bytes_of(
            &Hello {
                min,
                max,
                name: None,
            },
            0,
        );
        (bytes, len)
    };
    let (bytes, len) = hello(2, 5);
    let mut session = Session::default();
    assert_eq!(
        session.accept(control::HELLO, &bytes[..len], LEVELS),
        Accepted::Hello(Ok(Welcome { level: 3 }))
    );
    assert_eq!(session.accept(7, &[], LEVELS), Accepted::Serve(3));
    assert_eq!(
        session.accept(control::HELLO, &bytes[..len], LEVELS),
        Accepted::Hello(Err(status::LATE_HELLO))
    );
    assert_eq!(session.speak(levels(1, 1)), Ok(3));
    assert_eq!(session.level(), Some(3));

    let mut silent = Session::default();
    assert_eq!(silent.level(), None);
    assert_eq!(silent.accept(7, &[], LEVELS), Accepted::Serve(1));
    assert_eq!(
        silent.accept(control::HELLO, &bytes[..len], LEVELS),
        Accepted::Hello(Err(status::LATE_HELLO))
    );
    assert_eq!(silent.speak(levels(2, 2)), Ok(1));

    let mut failed = Session::default();
    let (far, far_len) = hello(6, 9);
    assert_eq!(
        failed.accept(control::HELLO, &far[..far_len], LEVELS),
        Accepted::Hello(Err(status::UNSUPPORTED))
    );
    assert_eq!(
        failed.accept(control::HELLO, &[1], LEVELS),
        Accepted::Hello(Err(status::BAD_MESSAGE))
    );
    assert_eq!(
        failed.accept(control::HELLO, &bytes[..len], LEVELS),
        Accepted::Hello(Ok(Welcome { level: 3 }))
    );
}

#[test]
fn a_named_protocol_serves_only_after_a_hello_with_its_name() {
    let hello = |name: Option<&str>| {
        let (bytes, len, _, _) = bytes_of(
            &Hello {
                min: 1,
                max: 1,
                name: name.map(Text),
            },
            0,
        );
        (bytes, len)
    };
    let greeter = Speaks {
        name: Some("dev.adkos.example.greeter"),
        ..levels(1, 1)
    };
    let wrong = Accepted::Hello(Err(status::WRONG_PROTOCOL));

    let mut session = Session::default();
    assert_eq!(session.speak(greeter), Err(status::WRONG_PROTOCOL));
    assert_eq!(session.accept(7, &[], greeter), wrong);
    for name in [
        None,
        Some("dev.adkos.example.other"),
        Some("dev.adkos.example.greete"),
    ] {
        let (bytes, len) = hello(name);
        assert_eq!(
            session.accept(control::HELLO, &bytes[..len], greeter),
            wrong
        );
    }
    let (bytes, len) = hello(greeter.name);
    assert_eq!(
        session.accept(control::HELLO, &bytes[..len], greeter),
        Accepted::Hello(Ok(Welcome { level: 1 }))
    );
    assert_eq!(session.accept(7, &[], greeter), Accepted::Serve(1));
    assert_eq!(session.speak(greeter), Ok(1));

    let mut registry = Session::default();
    assert_eq!(
        registry.accept(control::HELLO, &bytes[..len], LEVELS),
        wrong
    );
    assert_eq!(registry.accept(7, &[], LEVELS), Accepted::Serve(1));
}

#[test]
fn a_hello_takes_a_name_up_to_the_limit_and_refuses_longer_ones() {
    let named_hello = |len: usize| {
        let mut body = std::vec![1, 0, 0, 0, 1, 0, 0, 0, 1];
        body.extend_from_slice(&u32::try_from(len).unwrap_or(u32::MAX).to_le_bytes());
        body.extend(core::iter::repeat_n(b'a', len.min(MAX_MESSAGE * 4)));
        body
    };
    let name = "a".repeat(MAX_PROTOCOL_NAME);
    let speaks = Speaks {
        name: Some(&name),
        ..levels(1, 1)
    };
    assert_eq!(
        Session::default().accept(control::HELLO, &named_hello(MAX_PROTOCOL_NAME), speaks),
        Accepted::Hello(Ok(Welcome { level: 1 }))
    );
    for len in [
        MAX_PROTOCOL_NAME + 1,
        MAX_PROTOCOL_NAME * 10,
        u32::MAX as usize,
    ] {
        assert_eq!(
            Session::default().accept(control::HELLO, &named_hello(len), speaks),
            Accepted::Hello(Err(status::BAD_MESSAGE)),
            "{len}"
        );
        let long = "a".repeat(len.min(MAX_PROTOCOL_NAME * 10));
        let hello = Hello {
            min: 1,
            max: 1,
            name: Some(Text(&long)),
        };
        let mut bytes = [0; MAX_MESSAGE];
        let mut encoder = Encoder::new(&mut bytes, &mut [], 0);
        assert_eq!(hello.encode(&mut encoder), Err(Error::Long));
    }
}

#[test]
fn messages_put_the_header_first_and_replies_tell_errors_apart() {
    let request = Header {
        kind: Kind::Request,
        protocol: 9,
        method: control::HELLO,
        transaction: 1,
    };
    let mut bytes = [0; 32];
    let hello = Hello {
        min: 1,
        max: 1,
        name: None,
    };
    let (len, count) = message(request, &hello, 0, &mut bytes, &mut []).unwrap();
    assert_eq!((len, count), (HEADER_SIZE + 9, 0));
    let (header, body) = Header::decode(&bytes[..len]).unwrap();
    assert_eq!(header, request);
    assert_eq!(decode(body, &[], 0), Ok(hello));
    assert_eq!(
        message(request, &0_u8, 0, &mut [0; 15], &mut []),
        Err(Error::Full)
    );

    let response = Header {
        kind: Kind::Response,
        ..request
    };
    assert_eq!(
        reply(&response, &[4, 0, 0, 0], &[], 0),
        Ok(Ok(Welcome { level: 4 }))
    );
    let failed = Header {
        kind: Kind::Error,
        ..request
    };
    let code = status::UNSUPPORTED.to_le_bytes();
    assert_eq!(
        reply::<Welcome>(&failed, &code, &[], 0),
        Ok(Err(status::UNSUPPORTED))
    );
    for kind in [Kind::Request, Kind::Event] {
        let header = Header { kind, ..request };
        assert_eq!(reply::<Welcome>(&header, &code, &[], 0), Err(Error::Header));
    }
    assert_eq!(status::UNKNOWN_METHOD, CONTROL);
    assert_eq!(status::BAD_MESSAGE, CONTROL + 1);
    assert_eq!(status::UNSUPPORTED, CONTROL + 2);
    assert_eq!(status::LATE_HELLO, CONTROL + 3);
    assert_eq!(status::WRONG_PROTOCOL, CONTROL + 4);
    assert_eq!(MAX_BODY, 4080);
}

#[test]
fn an_answer_keeps_what_the_request_was_and_says_how_it_went() {
    let request = Header {
        kind: Kind::Request,
        protocol: 3,
        method: 5,
        transaction: 8,
    };
    let handle = Handle::<kind::Any>::new(9);
    let (mut bytes, mut handles) = ([0; 32], [0; 1]);
    let (len, count) = answer(&request, Ok(&handle), 0, &mut bytes, &mut handles).unwrap();
    let (header, body) = Header::decode(&bytes[..len]).unwrap();
    let kind = Kind::Response;
    assert_eq!(header, Header { kind, ..request });
    assert_eq!((count, handles), (1, [9]));
    assert_eq!(decode(body, &handles, 0), Ok(handle));

    let failed = Err::<&Handle, _>(7);
    let (len, count) = answer(&request, failed, 0, &mut bytes, &mut []).unwrap();
    let (header, body) = Header::decode(&bytes[..len]).unwrap();
    let kind = Kind::Error;
    assert_eq!(header, Header { kind, ..request });
    assert_eq!((count, decode(body, &[], 0)), (0, Ok(7_u32)));
}

#[test]
fn a_typed_handle_keeps_its_number_whatever_its_kind() {
    let memory = Handle::<kind::Memory>::new(7);
    let copy = memory;
    #[expect(clippy::clone_on_copy, reason = "the test covers the manual Clone")]
    let cloned = memory.clone();
    assert_eq!(memory.raw(), 7);
    assert_eq!(cloned.raw(), 7);
    assert_eq!(copy, cloned);
    assert_ne!(memory, Handle::new(8));
    assert_eq!(Handle::<kind::Channel>::default().raw(), 0);
    assert_eq!(std::format!("{memory:?}"), "Handle(7)");
}

#[test]
fn a_restriction_is_left_out_only_while_it_says_nothing() {
    let (mut bytes, mut handles) = ([0; 1], [0; 0]);
    let encoder = Encoder::new(&mut bytes, &mut handles, 0);
    assert_eq!(encoder.leave_out::<bool>(&None), Ok(()));
    assert_eq!(encoder.leave_out(&Some(false)), Err(Error::Level));
    assert_eq!(encoder.leave_out(&Some(true)), Err(Error::Level));
}

#[test]
fn a_records_digest_covers_its_domain_its_level_and_its_bytes_in_order() {
    let covered = |parts: [&[u8]; 3]| {
        assert_eq!(parts, [Page::DOMAIN, &[2, 1, 0, 0], &[7]]);
        [5; REF_SIZE]
    };
    let named = Ref::<Page>::of(0x0102, &[7], covered).unwrap();
    assert_eq!(named.digest(), &[5; REF_SIZE]);
    assert_eq!(named.read(0x0102, &[7], covered), Ok(7));
}

#[test]
fn a_record_is_no_longer_than_a_body_and_hashed_only_if_it_may_be_one() {
    let unhashed = |_: [&[u8]; 3]| -> [u8; REF_SIZE] { panic!("hashed") };
    let whole = [0; MAX_BODY];
    let long = [0; MAX_BODY + 1];
    assert_eq!(record::<Page>(1, &whole), Err(Error::Trailing));
    assert_eq!(record::<Page>(1, &long), Err(Error::Long));
    assert_eq!(Ref::<Page>::of(1, &[7, 7], unhashed), Err(Error::Trailing));
    assert_eq!(
        Ref::<Page>::default().read(1, &long, unhashed),
        Err(Error::Long)
    );
    assert_eq!(
        Ref::<Page>::default().read(1, &whole, |_| [5; REF_SIZE]),
        Err(Error::Digest)
    );
}
