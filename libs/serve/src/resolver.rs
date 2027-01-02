//! The names that programs ask for: which a name server is asked, and which
//! addresses they may lead to.
//!
//! Attack: `fuzz serve_internet`

use alloc::string::String;
use alloc::vec::Vec;
use core::net::Ipv4Addr;

use adkos_bytes::le;
use adkos_net::dns;
use adkos_net::dns::names::{NAMES, Names, Resolution};
use adkos_net::{DATAGRAM, FRAME, Lease, Limit, Owner, Stack};
use adkos_protocols::internet::{Address, Failure, ResolveResponse};
use adkos_wire::{self as wire, Bytes, Header, List, MAX_MESSAGE};

use crate::internet::{Link, NO_NETWORK};

/// Who asks the name servers, for the stack.
pub const RESOLVER: Owner = Owner::MAX;
/// The questions of one client that wait for an answer; past them it is `full`.
pub const MAX_QUESTIONS: usize = 8;
/// What a client asked for keeps its place in the table while it waits.
const _: () = assert!(NAMES > MAX_QUESTIONS);
/// How long a question waits, in milliseconds.
pub const PATIENCE: u64 = 30_000;

/// What names that no name server is asked end in, so that nobody learns of
/// them: they are of this machine, of its network without a server, or of Tor
/// (RFC 6761, 6762 and 7686).
const NEVER_ASKED: &[&str] = &["localhost", "local", "onion", "invalid"];
/// What names end in that only a local network gives, as do those of one word.
const LOCAL: &[&str] = &[
    "test",
    "internal",
    "home.arpa",
    "lan",
    "home",
    "corp",
    "intranet",
];

/// A machine and its port.
pub type Place = (adkos_net::Address, u16);
/// What a name leads to, and for how many seconds.
pub type Found = (adkos_net::Address, u32);

/// What there is to ask with: the stack, where frames go, and now in
/// milliseconds.
pub type Way<'w, L> = (&'w Stack, &'w mut L, u64);

/// Who gives a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Given {
    Here,
    Internet,
}

/// Whether `name` is `end` or ends in it as a whole word.
fn ends_in(name: &str, end: &str) -> bool {
    let mut words = name.rsplit('.');
    end.rsplit('.').all(|word| {
        words
            .next()
            .is_some_and(|own| own.eq_ignore_ascii_case(word))
    })
}

/// `name` without the dot that may end it, and who gives it, if it may be asked
/// for.
pub(crate) fn given(name: &str) -> Result<(&str, Given), Failure> {
    let name = name.strip_suffix('.').unwrap_or(name);
    let last = name.rsplit('.').next().unwrap_or_default();
    if !dns::valid(name.as_bytes()) || last.bytes().all(|byte| byte.is_ascii_digit()) {
        Err(Failure::Refused)
    } else if NEVER_ASKED.iter().any(|end| ends_in(name, end)) {
        Err(Failure::NotFound)
    } else if last.len() == name.len() || LOCAL.iter().any(|end| ends_in(name, end)) {
        Ok((name, Given::Here))
    } else {
        Ok((name, Given::Internet))
    }
}

/// Whether `address` is not one of the whole internet, by the registry of IANA for
/// special addresses.
fn is_local(address: adkos_net::Address) -> bool {
    let ip = Ipv4Addr::from(address);
    let is_special = matches!(
        address,
        [0 | 224..=255, ..] | [100, 64..=127, ..] | [192, 0, 0, _] | [198, 18 | 19, ..]
    );
    is_special || ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_documentation()
}

/// When to look up `name`, asked for `since` then, again, if no frame comes
/// before. It is in the past if that can go on at once.
pub(crate) fn due(names: &Names, (name, since): (&str, u64), stack: &Stack) -> u64 {
    let Ok((name, _)) = given(name) else {
        return 0;
    };
    if stack.lease().is_none() {
        return since.saturating_add(NO_NETWORK);
    }
    let again = names.due(name.as_bytes());
    again.map_or(0, |at| at.min(since.saturating_add(PATIENCE)))
}

/// Asks the name server.
#[derive(Debug)]
pub struct Resolver {
    port: u16,
    /// The server to ask in the place of the one that the network gives.
    pub server: Option<Place>,
}

impl Resolver {
    /// One that asks from `port`, unless another has it.
    #[must_use]
    pub fn new(stack: &mut Stack, port: u16) -> Option<Self> {
        stack.grant(RESOLVER, Limit::new(0, 1));
        let is_bound = stack.bind(RESOLVER, port);
        is_bound.then_some(Self { port, server: None })
    }

    /// The server to ask.
    fn target(&self, lease: Lease) -> Option<Place> {
        let given = (lease.dns != [0; 4]).then_some((lease.dns, dns::PORT));
        self.server.or(given)
    }

    /// What `name` leads to, asked for `since` then; `None` while nobody knows
    /// yet. What is known is in `names`, those of who asks. `seed` gives a number
    /// that nobody can guess.
    pub fn look_up<L: Link>(
        &self,
        names: &mut Names,
        (name, since): (&str, u64),
        (stack, link, now): Way<'_, L>,
        seed: impl FnOnce() -> Option<u32>,
    ) -> Option<Result<Found, Failure>> {
        let (name, given) = match given(name) {
            Ok(given) => given,
            Err(failure) => return Some(Err(failure)),
        };
        let waited = now.saturating_sub(since);
        let Some(lease) = stack.lease() else {
            return (waited >= NO_NETWORK).then_some(Err(Failure::NoNetwork));
        };
        let Some(target) = self.target(lease) else {
            return Some(Err(Failure::NoNetwork));
        };
        names.retry(now, |id, name| self.query((id, name), target, stack, link));
        match names.known(name.as_bytes(), now) {
            Some(Resolution::Known(address, _))
                if given == Given::Internet && is_local(address) =>
            {
                Some(Err(Failure::NotFound))
            }
            Some(Resolution::Known(address, left)) => {
                let seconds = u32::try_from(left.div_ceil(1000)).unwrap_or(u32::MAX);
                Some(Ok((address, seconds)))
            }
            Some(Resolution::Missing) => Some(Err(Failure::NotFound)),
            Some(Resolution::Unanswered) => Some(Err(Failure::TimedOut)),
            _ if waited >= PATIENCE => Some(Err(Failure::TimedOut)),
            Some(Resolution::Waiting) => None,
            None => {
                let [low, high, ..] = seed()?.to_le_bytes();
                let id = le::u16([low, high]);
                names.asked(name.as_bytes(), id, now);
                self.query((id, name.as_bytes()), target, stack, link);
                None
            }
        }
    }

    /// Sends the query `id` for `name` to the server `target`.
    fn query(&self, (id, name): (u16, &[u8]), target: Place, stack: &Stack, link: &mut impl Link) {
        let (mut packet, mut frame) = ([0; dns::QUERY], [0; FRAME]);
        let len = dns::query(id, name, &mut packet).unwrap_or(0);
        let packet = packet.get(..len).filter(|packet| !packet.is_empty());
        let sent =
            packet.map(|packet| stack.send_to(RESOLVER, self.port, target, packet, &mut frame));
        let frame = sent.and_then(|(_, sent)| frame.get(..sent));
        if let Some(frame) = frame.filter(|frame| !frame.is_empty()) {
            link.send(frame);
        }
    }

    /// Gives `tell` each answer of the server that arrived, for all the names that
    /// wait.
    pub fn hear(&self, stack: &mut Stack, mut tell: impl FnMut(&[u8])) {
        let target = stack.lease().and_then(|lease| self.target(lease));
        let mut packet = [0; DATAGRAM];
        while let Some((address, port, len)) = stack.receive_from(RESOLVER, self.port, &mut packet)
        {
            if let Some(packet) = packet.get(..len)
                && Some((address, port)) == target
            {
                tell(packet);
            }
        }
    }
}

/// A `resolve` that waits for its answer.
#[derive(Debug)]
struct Question {
    header: Header,
    level: u32,
    name: String,
    since: u64,
}

/// What one client asked for, and what is known of it: no other learns of it.
#[derive(Debug, Default)]
pub struct Questions {
    pub names: Names,
    waiting: Vec<Question>,
}

impl Questions {
    /// Takes the `resolve` of `name` that came with `header`, to be answered by
    /// [`Self::answer`].
    ///
    /// # Errors
    ///
    /// [`Failure::Full`] when [`MAX_QUESTIONS`] wait.
    pub fn ask(&mut self, header: Header, level: u32, name: &str, now: u64) -> Result<(), Failure> {
        if self.waiting.len() >= MAX_QUESTIONS {
            return Err(Failure::Full);
        }
        self.waiting.push(Question {
            header,
            level,
            name: name.into(),
            since: now,
        });
        Ok(())
    }

    /// Answers each question whose answer is known through `deliver`, which is false
    /// for a client that does not take it: it is tried again until the question is
    /// too old.
    pub fn answer<L: Link>(
        &mut self,
        resolver: &Resolver,
        (stack, link, now): Way<'_, L>,
        mut seed: impl FnMut() -> Option<u32>,
        mut deliver: impl FnMut(&[u8]) -> bool,
    ) {
        let Self { names, waiting } = self;
        waiting.retain(|question| {
            let asked = (question.name.as_str(), question.since);
            let found = resolver.look_up(names, asked, (stack, link, now), &mut seed);
            let Some(found) = found else {
                return true;
            };
            let mut bytes = [0; MAX_MESSAGE];
            let len = encode(question, found, &mut bytes);
            let answer = len.and_then(|len| bytes.get(..len));
            let sent = answer.is_none_or(&mut deliver);
            !sent && now.saturating_sub(question.since) < PATIENCE
        });
    }

    /// When [`Self::answer`] has something to do next, if no frame comes before;
    /// in the past if an answer waits for its client to take it.
    #[must_use]
    pub fn due(&self, stack: &Stack) -> Option<u64> {
        let waiting = self.waiting.iter();
        waiting
            .map(|question| due(&self.names, (&question.name, question.since), stack))
            .min()
    }
}

/// Writes what was `found` for `question`, and returns how many bytes it took.
fn encode(question: &Question, found: Result<Found, Failure>, bytes: &mut [u8]) -> Option<usize> {
    let found = found.as_ref().map(|(ip, seconds)| {
        let address = Address::default().with_ip(Bytes(ip));
        ResolveResponse::default()
            .with_addresses(List::from_slice(&[address]).unwrap_or_default())
            .with_seconds(*seconds)
    });
    let found = found.as_ref().map_err(|failure| failure.value());
    let written = wire::answer(&question.header, found, question.level, bytes, &mut []);
    written.ok().map(|(len, _)| len)
}
