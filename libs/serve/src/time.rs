//! The time of day (`docs/time.md`): what the time service answers, from the
//! firmware clock at the start of the machine or as its owner set it.
//!
//! Attack: `fuzz serve_time`

use alloc::vec::Vec;

use adkos_protocols::clock::{self, Abilities, AbilitiesResponse, ReadResponse, SetResponse};
use adkos_protocols::time::{
    self, ChangedEvent, Event, Failure, NOW, NowResponse, Reading, Request,
};
use adkos_wire::control::{Accepted, Session};
use adkos_wire::{self as wire, Header, Kind, MAX_MESSAGE, status};

const PER_MILLISECOND: u64 = 1_000_000;
/// 2026-01-01, in nanoseconds since 1970: no release is older, so a clock that
/// tells an earlier date was reset.
const EARLIEST: u64 = 1_767_225_600 * 1_000 * PER_MILLISECOND;

/// The time by the firmware clock, which told so many nanoseconds since 1970
/// when the clocks of the kernel began. Nobody vouches for it.
#[must_use]
pub fn kept(started: Option<u64>) -> Reading {
    let nanoseconds = started.map_or(EARLIEST, |started| started.max(EARLIEST));
    Reading::default().with_nanoseconds(nanoseconds)
}

/// Answers the request of the owner's `clock` with this `header` and `body` into
/// `bytes`, and returns the length of the answer. It sets `reading`, for which
/// nobody vouches then either.
///
/// # Errors
///
/// When `bytes` has no room for the answer.
fn answer_clock(
    reading: &mut Reading,
    (header, body): (&Header, &[u8]),
    (level, bytes): (u32, &mut [u8]),
) -> Result<usize, wire::Error> {
    let written = match clock::Request::decode(header, body, &[], level) {
        Ok(clock::Request::Abilities(_)) => {
            let abilities = Abilities::default()
                .with_resolution(PER_MILLISECOND)
                .with_settable(true);
            let told = AbilitiesResponse::default().with_abilities(abilities);
            wire::answer(header, Ok(&told), level, bytes, &mut [])
        }
        Ok(clock::Request::Read(_)) => {
            let read = clock::Reading::default()
                .with_nanoseconds(reading.nanoseconds)
                .with_at(reading.at)
                .with_within(PER_MILLISECOND);
            let told = ReadResponse::default().with_reading(read);
            wire::answer(header, Ok(&told), level, bytes, &mut [])
        }
        Ok(clock::Request::Set(set)) if set.nanoseconds >= EARLIEST => {
            *reading = Reading::default()
                .with_nanoseconds(set.nanoseconds)
                .with_at(set.at);
            wire::answer(header, Ok(&SetResponse::default()), level, bytes, &mut [])
        }
        request => {
            let code = match request {
                Ok(clock::Request::Set(_)) => clock::Failure::Refused.value(),
                Ok(clock::Request::Adjust(_) | clock::Request::Wake(_)) => {
                    clock::Failure::Unsupported.value()
                }
                Ok(_) | Err(wire::Error::Method) => status::UNKNOWN_METHOD,
                Err(_) => status::BAD_MESSAGE,
            };
            wire::answer::<SetResponse>(header, Err(code), level, bytes, &mut [])
        }
    };
    written.map(|(len, _)| len)
}

/// Answers the request with this `header` and `body` into `bytes`, with the
/// `reading` there is, and returns the length of the answer.
///
/// # Errors
///
/// When `bytes` has no room for the answer.
pub fn answer(
    reading: Reading,
    (header, body): (&Header, &[u8]),
    (level, bytes): (u32, &mut [u8]),
) -> Result<usize, wire::Error> {
    let now = NowResponse::default().with_reading(reading);
    let result = match Request::decode(header, body, &[], level) {
        Ok(Request::Now(_)) => Ok(&now),
        Ok(Request::Zones(_)) => Err(Failure::NoZones.value()),
        Ok(_) | Err(wire::Error::Method) => Err(status::UNKNOWN_METHOD),
        Err(_) => Err(status::BAD_MESSAGE),
    };
    wire::answer(header, result, level, bytes, &mut []).map(|(len, _)| len)
}

/// The levels of `time` that the service speaks.
pub const LEVELS: wire::control::Speaks<'static> = time::speaks::<{ time::SINCE }>();

/// The levels of `clock` that the service speaks to `users`.
const CLOCK_LEVELS: wire::control::Speaks<'static> = clock::speaks::<{ clock::SINCE }>();

/// One that asks for the time, on its channel.
#[derive(Debug)]
struct Client {
    channel: u64,
    /// Whether it may set the time.
    sets: bool,
    time: Session,
    clock: Session,
    /// Whether it was told the time, and not yet that it changed.
    told: bool,
}

impl Client {
    fn new(channel: u64, sets: bool) -> Self {
        Self {
            channel,
            sets,
            time: Session::default(),
            clock: Session::default(),
            told: false,
        }
    }

    /// Writes the answer to `message`, which may set the `reading`, into `bytes`
    /// and returns its length: 0 for one that cannot be read or wants none.
    fn answer(&mut self, reading: &mut Reading, message: &[u8], bytes: &mut [u8]) -> usize {
        let Ok((header, body)) = Header::decode(message) else {
            return 0;
        };
        if header.kind != Kind::Request || header.transaction == 0 {
            return 0;
        }
        let sets = self.sets && header.protocol == clock::PROTOCOL;
        let (session, levels) = if sets {
            (&mut self.clock, CLOCK_LEVELS)
        } else {
            (&mut self.time, LEVELS)
        };
        let asked = (&header, body);
        let answered = match session.accept(header.method, body, levels) {
            Accepted::Hello(agreed) => {
                let agreed = agreed.as_ref().map_err(|code| *code);
                wire::answer(&header, agreed, 0, bytes, &mut []).map(|(len, _)| len)
            }
            Accepted::Serve(level) if sets => answer_clock(reading, asked, (level, bytes)),
            Accepted::Serve(level) => {
                self.told |= header.method == NOW;
                answer(*reading, asked, (level, bytes))
            }
        };
        answered.unwrap_or(0)
    }

    /// Tells it once with `send` that the time it was told no longer holds.
    fn tell_changed(&mut self, send: &mut impl FnMut(u64, &[u8]) -> bool) {
        let mut bytes = [0; MAX_MESSAGE];
        let changed = Event::Changed(ChangedEvent::default());
        if self.told
            && let Ok((len, _)) = changed.encode(time::SINCE, &mut bytes, &mut [])
            && send(self.channel, bytes.get(..len).unwrap_or_default())
        {
            self.told = false;
        }
    }
}

/// The time there is, and those who ask for it.
#[derive(Debug)]
pub struct Service {
    reading: Reading,
    clients: Vec<Client>,
}

impl Service {
    /// Tells `reading` on the channels to `users`, which sets the time for the
    /// owner of the machine, and to the `others`, which may not.
    #[must_use]
    pub fn new(reading: Reading, users: u64, others: [u64; 2]) -> Self {
        let mut clients = Vec::from(others.map(|channel| Client::new(channel, false)));
        clients.push(Client::new(users, true));
        Self { reading, clients }
    }

    /// The channels of the clients that are left.
    #[must_use]
    pub fn channels(&self) -> Vec<u64> {
        self.clients.iter().map(|client| client.channel).collect()
    }

    /// Forgets the client on `channel`, which closed.
    pub fn close(&mut self, channel: u64) {
        self.clients.retain(|client| client.channel != channel);
    }

    /// Answers the `message` that came on `channel` with `send`, which says whether
    /// it sent it. All hear that the time changed before who set it hears that it
    /// did, so that what it does next gets a date by the new one.
    pub fn answer(
        &mut self,
        channel: u64,
        message: &[u8],
        mut send: impl FnMut(u64, &[u8]) -> bool,
    ) {
        let Some(client) = self.clients.iter_mut().find(|one| one.channel == channel) else {
            return;
        };
        let (mut bytes, before) = ([0; MAX_MESSAGE], self.reading);
        let len = client.answer(&mut self.reading, message, &mut bytes);
        if self.reading != before {
            for client in &mut self.clients {
                client.tell_changed(&mut send);
            }
        }
        if len > 0 {
            send(channel, bytes.get(..len).unwrap_or_default());
        }
    }
}
