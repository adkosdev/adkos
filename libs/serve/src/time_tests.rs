use adkos_protocols::time::{
    self, Failure, NowRequest, NowResponse, Reading, Request, ZonesRequest,
};
use adkos_wire::{Header, Kind, MAX_MESSAGE, reply, status};

use crate::time::{answer, kept};

const SECOND: u64 = 1_000_000_000;
const EARLIEST: u64 = 1_767_225_600 * SECOND;

/// What a request with `method` and `body` is answered: a reading, or the
/// status it was refused with.
fn asked(reading: Reading, method: u32, body: &[u8]) -> Result<Reading, u32> {
    let header = Header {
        kind: Kind::Request,
        protocol: time::PROTOCOL,
        method,
        transaction: 7,
    };
    let mut bytes = [0; MAX_MESSAGE];
    let len = answer(reading, (&header, body), (time::SINCE, &mut bytes)).unwrap();
    let (header, body) = Header::decode(&bytes[..len]).unwrap();
    assert_eq!(header.transaction, 7);
    let now = reply::<NowResponse>(&header, body, &[], time::SINCE).unwrap();
    now.map(|now| now.reading)
}

#[test]
fn now_is_the_reading_and_there_are_no_zones() {
    let reading = kept(Some(EARLIEST + SECOND));
    assert_eq!((reading.at, reading.within), (0, None));
    let now = Request::Now(NowRequest::default()).method();
    let zones = Request::Zones(ZonesRequest::default()).method();
    assert_eq!(asked(reading, now, &[]), Ok(reading));
    let refused = Err(Failure::NoZones.value());
    assert_eq!(asked(reading, zones, &[]), refused);
    assert_eq!(asked(reading, 99, &[]), Err(status::UNKNOWN_METHOD));
    assert_eq!(asked(reading, now, &[1]), Err(status::BAD_MESSAGE));
}

#[test]
fn a_clock_that_was_reset_or_is_missing_tells_the_earliest_date() {
    for started in [None, Some(0), Some(EARLIEST - 1), Some(EARLIEST)] {
        assert_eq!(kept(started).nanoseconds, EARLIEST);
    }
    assert_eq!(kept(Some(EARLIEST + 1)).nanoseconds, EARLIEST + 1);
}
