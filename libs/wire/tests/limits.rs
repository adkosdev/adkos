//! The limits of the wire format pushed far over: bodies and handle lists at
//! `MAX_BODY`, `MAX_MESSAGE` and `MAX_HANDLES`, ten times over them, and
//! hostile bytes that claim lengths and counts of `u32::MAX`. Above a limit
//! every call fails with an error, writes nothing it reports, and the same
//! buffers work again within the limit.

use adkos_wire::{
    Bytes, Decoder, Encoder, Error, HEADER_SIZE, Handle, Header, Kind, List, MAX_BODY, MAX_HANDLES,
    MAX_MESSAGE, Text, decode, encode, message,
};

const TEN_BODIES: usize = MAX_BODY.saturating_mul(10);
const TEN_HANDLE_LISTS: usize = MAX_HANDLES.saturating_mul(10);
/// Bytes of a length, a count or a handle index on the wire.
const WORD: usize = 4;

fn header() -> Header {
    Header {
        kind: Kind::Request,
        protocol: 1,
        method: 2,
        transaction: 3,
    }
}

/// A body that starts with `claimed` as a length or count, then `rest`.
fn claiming(claimed: u32, rest: &[u8]) -> Vec<u8> {
    let mut body = claimed.to_le_bytes().to_vec();
    body.extend_from_slice(rest);
    body
}

/// The data of a `bytes` field that fills a body exactly: the body less its
/// length word.
fn filling_data() -> Vec<u8> {
    vec![7; MAX_BODY.saturating_sub(WORD)]
}

/// The wire format holds a message to `MAX_MESSAGE` through the buffer of
/// that size every sender encodes into, as here.
#[test]
fn a_message_fills_max_message_and_one_byte_more_is_refused() {
    let mut bytes = [0; MAX_MESSAGE];
    let mut handles = [0; MAX_HANDLES];
    let data = filling_data();
    let full = Bytes::<MAX_BODY>(&data);
    let written = message(header(), &full, 0, &mut bytes, &mut handles);
    assert_eq!(written, Ok((MAX_MESSAGE, 0)));
    let mut over = data.clone();
    over.push(7);
    let refused = message(
        header(),
        &Bytes::<MAX_BODY>(&over),
        0,
        &mut bytes,
        &mut handles,
    );
    assert_eq!(refused, Err(Error::Full));
    assert_eq!(
        message(header(), &full, 0, &mut bytes, &mut handles),
        Ok((MAX_MESSAGE, 0))
    );
}

#[test]
fn a_message_ten_times_max_message_is_refused_and_decodes_as_nothing() {
    let mut bytes = [0; MAX_MESSAGE];
    let mut handles = [0; MAX_HANDLES];
    let huge = vec![7; TEN_BODIES];
    let refused = message(
        header(),
        &Bytes::<TEN_BODIES>(&huge),
        0,
        &mut bytes,
        &mut handles,
    );
    assert_eq!(refused, Err(Error::Full));
    let mut incoming = header().encode().to_vec();
    incoming.extend(claiming(u32::MAX, &huge));
    let (_, body) = Header::decode(&incoming).unwrap();
    assert_eq!(body.len(), incoming.len().saturating_sub(HEADER_SIZE));
    assert_eq!(decode::<Bytes<MAX_BODY>>(body, &[], 0), Err(Error::Long));
    let data = filling_data();
    let written = message(
        header(),
        &Bytes::<MAX_BODY>(&data),
        0,
        &mut bytes,
        &mut handles,
    );
    assert_eq!(written, Ok((MAX_MESSAGE, 0)));
}

#[test]
fn a_body_fills_max_body_and_ten_times_over_is_refused() {
    let mut bytes = [0; MAX_BODY];
    let data = filling_data();
    assert_eq!(
        encode(&Bytes::<MAX_BODY>(&data), 0, &mut bytes, &mut []),
        Ok((MAX_BODY, 0))
    );
    let huge = vec![7; TEN_BODIES];
    let refused = encode(&Bytes::<TEN_BODIES>(&huge), 0, &mut bytes, &mut []);
    assert_eq!(refused, Err(Error::Full));
    let over_maximum = encode(&Bytes::<MAX_BODY>(&huge), 0, &mut bytes, &mut []);
    assert_eq!(over_maximum, Err(Error::Long));
    let again = encode(&Bytes::<MAX_BODY>(&data), 0, &mut bytes, &mut []);
    assert_eq!(again, Ok((MAX_BODY, 0)));
    let decoded = decode::<Bytes<MAX_BODY>>(&bytes, &[], 0).map(|value| value.0.len());
    assert_eq!(decoded, Ok(data.len()));
}

#[test]
fn bodies_ten_times_max_body_do_not_decode() {
    let huge = vec![7; TEN_BODIES];
    let whole = claiming(u32::try_from(TEN_BODIES).unwrap(), &huge);
    assert_eq!(decode::<Bytes<MAX_BODY>>(&whole, &[], 0), Err(Error::Long));
    let fitting = u32::try_from(MAX_BODY.saturating_sub(WORD)).unwrap();
    let trailing = claiming(fitting, &huge);
    assert_eq!(
        decode::<Bytes<MAX_BODY>>(&trailing, &[], 0),
        Err(Error::Trailing)
    );
    let body = claiming(fitting, &filling_data());
    assert_eq!(body.len(), MAX_BODY);
    assert!(decode::<Bytes<MAX_BODY>>(&body, &[], 0).is_ok());
}

#[test]
fn lengths_and_counts_of_u32_max_in_a_body_are_refused_without_reading_them() {
    let rest = [1, 2, 3, 4];
    let hostile = claiming(u32::MAX, &rest);
    assert_eq!(
        decode::<Bytes<MAX_BODY>>(&hostile, &[], 0),
        Err(Error::Long)
    );
    assert_eq!(decode::<Text<MAX_BODY>>(&hostile, &[], 0), Err(Error::Long));
    assert_eq!(
        decode::<List<u8, MAX_BODY>>(&hostile, &[], 0),
        Err(Error::Long)
    );
    assert_eq!(
        decode::<Bytes<{ usize::MAX }>>(&hostile, &[], 0),
        Err(Error::Short)
    );
    let millions = claiming(1_000_000, &rest);
    assert_eq!(
        decode::<Bytes<MAX_BODY>>(&millions, &[], 0),
        Err(Error::Long)
    );
    let honest = claiming(u32::try_from(rest.len()).unwrap(), &rest);
    let decoded = decode::<Bytes<MAX_BODY>>(&honest, &[], 0).map(|value| value.0);
    assert_eq!(decoded, Ok(&rest[..]));
}

#[test]
fn a_message_carries_max_handles_and_ten_times_over_is_refused() {
    let mut bytes = [0; MAX_BODY];
    let mut handles = [0; TEN_HANDLE_LISTS];
    let many = [Handle::<adkos_wire::kind::Any>::new(9); TEN_HANDLE_LISTS];
    let at_limit = List::<Handle, MAX_HANDLES>::from_slice(&many[..MAX_HANDLES]).unwrap();
    let written = encode(&at_limit, 0, &mut bytes, &mut handles);
    assert_eq!(written.map(|(_, count)| count), Ok(MAX_HANDLES));
    let over = List::<Handle, TEN_HANDLE_LISTS>::from_slice(&many).unwrap();
    let refused = encode(&over, 0, &mut bytes, &mut handles);
    assert_eq!(refused, Err(Error::TooManyHandles));
    assert!(List::<Handle, MAX_HANDLES>::from_slice(&many).is_none());
    let again = encode(&at_limit, 0, &mut bytes, &mut handles);
    assert_eq!(again.map(|(_, count)| count), Ok(MAX_HANDLES));
}

#[test]
fn a_handle_past_max_handles_writes_nothing() {
    let mut bytes = [0; MAX_BODY];
    let mut handles = [0; TEN_HANDLE_LISTS];
    let mut encoder = Encoder::new(&mut bytes, &mut handles, 0);
    for handle in 0..MAX_HANDLES {
        encoder.handle(u64::try_from(handle).unwrap()).unwrap();
    }
    assert_eq!(encoder.handle(u64::MAX), Err(Error::TooManyHandles));
    assert_eq!(
        encoder.finish(),
        (MAX_HANDLES.saturating_mul(WORD), MAX_HANDLES)
    );
    assert!(handles[MAX_HANDLES..].iter().all(|&handle| handle == 0));
}

#[test]
fn decoders_refuse_ten_times_max_handles_and_indices_of_u32_max() {
    let sent = [5; TEN_HANDLE_LISTS];
    let too_many = Decoder::new(&[], &sent, 0).map(|_| ());
    assert_eq!(too_many, Err(Error::TooManyHandles));
    let one_over = Decoder::new(&[], &sent[..=MAX_HANDLES], 0).map(|_| ());
    assert_eq!(one_over, Err(Error::TooManyHandles));
    let index = u32::MAX.to_le_bytes();
    assert_eq!(decode::<Handle>(&index, &sent[..1], 0), Err(Error::Handle));
    let count = claiming(u32::MAX, &[]);
    let decoded = decode::<List<Handle, MAX_HANDLES>>(&count, &sent[..MAX_HANDLES], 0);
    assert_eq!(decoded.map(|_| ()), Err(Error::Long));
    let mut body = claiming(u32::try_from(MAX_HANDLES).unwrap(), &[]);
    for index in 0..u32::try_from(MAX_HANDLES).unwrap() {
        body.extend_from_slice(&index.to_le_bytes());
    }
    let list = decode::<List<Handle, MAX_HANDLES>>(&body, &sent[..MAX_HANDLES], 0);
    assert_eq!(list.map(|list| list.as_slice().len()), Ok(MAX_HANDLES));
}
