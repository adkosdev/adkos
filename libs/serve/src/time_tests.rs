use alloc::vec::Vec;

use adkos_protocols::clock::{
    self, AdjustRequest, ReadRequest, ReadResponse, SetRequest, SetResponse,
};
use adkos_protocols::time::{
    self, ChangedEvent, Event, Failure, NowRequest, NowResponse, Reading, Request, ZonesRequest,
};
use adkos_wire::{Header, Kind, MAX_MESSAGE, Wire, reply, status};

use crate::time::{Service, answer, kept};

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

const SHELL: u64 = 3;
const FILES: u64 = 4;
const USERS: u64 = 5;

/// A service at the earliest date, and what it sent, with the channel of each.
struct Asked {
    service: Service,
    sent: Vec<(u64, Vec<u8>)>,
}

impl Asked {
    fn new() -> Self {
        Self {
            service: Service::new(kept(None), USERS, [SHELL, FILES]),
            sent: Vec::new(),
        }
    }

    fn send(&mut self, channel: u64, message: &[u8]) {
        let sent = &mut self.sent;
        self.service.answer(channel, message, |to, bytes| {
            sent.push((to, bytes.to_vec()));
            true
        });
    }

    /// What `channel` is answered to `request` of `clock`, with `more` after its
    /// body, or the status it is refused with. The answer is the last sent.
    fn clock<T: for<'a> Wire<'a>>(
        &mut self,
        channel: u64,
        request: clock::Request,
        more: &[u8],
    ) -> Result<T, u32> {
        let mut bytes = [0; MAX_MESSAGE];
        let (len, _) = request
            .encode(7, clock::SINCE, &mut bytes, &mut [])
            .unwrap();
        self.send(channel, &[&bytes[..len], more].concat());
        let (to, answer) = self.sent.pop().unwrap();
        let (header, body) = Header::decode(&answer).unwrap();
        assert_eq!((to, header.transaction), (channel, 7));
        reply::<T>(&header, body, &[], clock::SINCE).unwrap()
    }

    fn set(&mut self, channel: u64, nanoseconds: u64, more: &[u8]) -> Result<(), u32> {
        let set = SetRequest::default().with_nanoseconds(nanoseconds);
        let set = clock::Request::Set(set.with_at(3));
        self.clock::<SetResponse>(channel, set, more).map(|_| ())
    }

    fn now(&mut self, channel: u64) -> Reading {
        let (mut bytes, now) = ([0; MAX_MESSAGE], Request::Now(NowRequest::default()));
        let (len, _) = now.encode(7, time::SINCE, &mut bytes, &mut []).unwrap();
        self.send(channel, &bytes[..len]);
        let (to, answer) = self.sent.pop().unwrap();
        assert_eq!(to, channel);
        let (header, body) = Header::decode(&answer).unwrap();
        let now = reply::<NowResponse>(&header, body, &[], time::SINCE).unwrap();
        now.unwrap().reading
    }

    /// Who was told that the time changed, since this was last asked.
    fn told(&mut self) -> Vec<u64> {
        let told = core::mem::take(&mut self.sent);
        for (_, event) in &told {
            let (header, body) = Header::decode(event).unwrap();
            let event = Event::decode(&header, body, &[], time::SINCE);
            assert!(matches!(event, Ok(Event::Changed(_))));
        }
        told.into_iter().map(|(channel, _)| channel).collect()
    }
}

#[test]
fn users_sets_the_time_but_not_before_the_earliest() {
    let mut asked = Asked::new();
    let refused = Err(clock::Failure::Refused.value());
    assert_eq!(asked.set(USERS, EARLIEST - 1, &[]), refused);
    let broken = asked.set(USERS, EARLIEST + 1, &[1]);
    assert_eq!(broken, Err(status::BAD_MESSAGE));
    assert_eq!(asked.now(FILES), kept(None));
    assert_eq!(asked.set(USERS, EARLIEST, &[]), Ok(()));
    let expected = Reading::default().with_nanoseconds(EARLIEST).with_at(3);
    assert_eq!(asked.now(FILES), expected);
    let read = clock::Request::Read(ReadRequest::default());
    let told: ReadResponse = asked.clock(USERS, read, &[]).unwrap();
    assert_eq!((told.reading.nanoseconds, told.reading.at), (EARLIEST, 3));
}

#[test]
fn only_users_sets_the_time() {
    let mut asked = Asked::new();
    for other in [SHELL, FILES] {
        assert!(asked.set(other, EARLIEST + 1, &[]).is_err());
    }
    asked.service.close(USERS);
    assert_eq!(asked.service.channels(), [SHELL, FILES]);
    asked.send(USERS, &[]);
    assert_eq!(asked.now(FILES), kept(None));
}

#[test]
fn who_knows_the_time_hears_once_that_it_changed_before_it_is_set() {
    let mut asked = Asked::new();
    asked.set(USERS, EARLIEST + 1, &[]).unwrap();
    assert_eq!(asked.told(), []);
    asked.now(FILES);
    asked.set(USERS, EARLIEST + 1, &[]).unwrap();
    assert_eq!(asked.told(), []);
    asked.set(USERS, EARLIEST + 2, &[]).unwrap();
    asked.set(USERS, EARLIEST + 3, &[]).unwrap();
    assert_eq!(asked.told(), [FILES]);
    asked.now(SHELL);
    asked.now(FILES);
    asked.set(USERS, EARLIEST + 4, &[]).unwrap();
    assert_eq!(asked.told(), [SHELL, FILES]);
}

#[test]
fn what_is_no_request_gets_no_answer() {
    let mut asked = Asked::new();
    let set = SetRequest::default().with_nanoseconds(EARLIEST + 1);
    let mut bytes = [0; MAX_MESSAGE];
    let set = clock::Request::Set(set).encode(0, clock::SINCE, &mut bytes, &mut []);
    asked.send(USERS, &bytes[..set.unwrap().0]);
    let event = Event::Changed(ChangedEvent::default());
    let event = event.encode(time::SINCE, &mut bytes, &mut []);
    asked.send(USERS, &bytes[..event.unwrap().0]);
    asked.send(USERS, &[1]);
    assert!(asked.sent.is_empty());
    assert_eq!(asked.now(FILES), kept(None));
}

#[test]
fn users_cannot_adjust_the_clock_and_learns_so() {
    let mut asked = Asked::new();
    let adjust = clock::Request::Adjust(AdjustRequest::default().with_rate(1));
    let unsupported = Err(clock::Failure::Unsupported.value());
    let adjusted = asked.clock::<SetResponse>(USERS, adjust, &[]);
    assert_eq!(adjusted.map(|_| ()), unsupported);
    let abilities = clock::Request::Abilities(clock::AbilitiesRequest::default());
    let told: clock::AbilitiesResponse = asked.clock(USERS, abilities, &[]).unwrap();
    let told = told.abilities;
    assert!(told.settable && !told.wakes && !told.turns_on);
    assert_eq!((told.adjusts, told.scale), (0, clock::Scale::Utc));
    assert_eq!(asked.now(SHELL), kept(None));
}
