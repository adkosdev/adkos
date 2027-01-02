//! The names that a program asks for, from the question to where it may lead.

extern crate std;

use core::cell::RefCell;
use std::format;
use std::string::String;
use std::vec::Vec;

use adkos_net::peer::{GIVEN, OWN, SERVER, TcpPeer, leased, udp_frame};
use adkos_net::{Address, FRAME, Limit, Stack, dns};
use adkos_protocols::internet::{
    self, ConnectNameRequest, ConnectNameResponse, Failure, RESOLVE, ResolveResponse,
};
use adkos_protocols::tcp;
use adkos_wire::{Header, Text, reply};

use crate::internet_tests::{ASKS_FROM, PROGRAM, Served};
use crate::resolver::{Given, MAX_QUESTIONS, Questions, RESOLVER, Resolver, given};

/// Where a query starts in a frame: after the headers of Ethernet, IP and UDP.
const QUERY: usize = 42;
const PUBLIC: Address = [93, 184, 215, 14];

/// The answer of the server to the query in `frame`, for a minute.
fn answer(frame: &[u8], address: Option<Address>) -> Vec<u8> {
    let mut packet = frame[QUERY..].to_vec();
    packet[2] = 0x81;
    packet[3] = if address.is_some() { 0x80 } else { 0x83 };
    if let Some(address) = address {
        packet[7] = 1;
        packet.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
        packet.extend(address);
    }
    packet
}

/// The name that the query in `frame` asks for.
fn asked(frame: &[u8]) -> String {
    let mut rest = &frame[QUERY + 12..];
    let mut words = Vec::new();
    while let Some((&len, tail)) = rest.split_first().filter(|(len, _)| **len > 0) {
        let (word, tail) = tail.split_at(usize::from(len));
        words.push(String::from_utf8(word.to_vec()).unwrap());
        rest = tail;
    }
    words.join(".")
}

/// The answer on each transaction: an address with its seconds, or why not.
type Answers = Vec<(u32, Result<(Vec<u8>, u32), Failure>)>;

fn decoded(bytes: &[u8]) -> (u32, Result<(Vec<u8>, u32), Failure>) {
    let (header, body) = Header::decode(bytes).unwrap();
    let found = reply::<ResolveResponse<'_>>(&header, body, &[], 0).unwrap();
    let found = found.map(|found| {
        let addresses = found.addresses.as_slice();
        assert_eq!(addresses.len(), 1);
        (addresses[0].ip.0.to_vec(), found.seconds)
    });
    let found = found.map_err(|code| Failure::from_value(code).unwrap());
    (header.transaction, found)
}

impl Served {
    fn ask_name(&mut self, questions: &mut Questions, call: u32, name: &str) -> bool {
        let header = Header {
            transaction: call,
            ..Self::header(internet::PROTOCOL, RESOLVE)
        };
        questions.ask(header, 0, name, self.now).is_ok()
    }

    /// Answers what is known of `questions`.
    fn answers(&mut self, questions: &mut Questions) -> Answers {
        let told = RefCell::new(Answers::new());
        let way = (&self.stack, &mut self.out, self.now);
        questions.answer(
            &self.resolver,
            way,
            || {
                self.seed = self.seed.wrapping_add(1);
                Some(self.seed)
            },
            |bytes| {
                told.borrow_mut().push(decoded(bytes));
                true
            },
        );
        told.into_inner()
    }

    /// In how many milliseconds `questions` have something to do, if nothing
    /// comes before.
    fn asks_in(&self, questions: &Questions) -> Option<u64> {
        let due = questions.due(&self.stack);
        due.map(|due| due.saturating_sub(self.now))
    }

    /// The queries that went out.
    fn queries(&mut self) -> Vec<Vec<u8>> {
        core::mem::take(&mut self.out.frames)
    }

    /// Brings `packet` from a server to who asks and to the connections.
    fn says(&mut self, from: (Address, u16), packet: &[u8], questions: &mut Questions) {
        let frame = udp_frame((from.0, GIVEN), (from.1, ASKS_FROM), packet);
        self.stack.receive(&frame, &mut [0; FRAME]);
        let now = self.now;
        self.resolver.hear(&mut self.stack, |packet| {
            questions.names.answered(packet, now);
            for names in self.sockets.names() {
                names.answered(packet, now);
            }
        });
    }

    /// What `name` leads to when the server says that it is at `address`.
    fn leads(&mut self, name: &str, address: Address) -> Result<Vec<u8>, Failure> {
        let mut questions = Questions::default();
        assert!(self.ask_name(&mut questions, 1, name));
        assert_eq!(self.answers(&mut questions), []);
        let queries = self.queries();
        assert_eq!(asked(&queries[0]), name.trim_end_matches('.'));
        let packet = answer(&queries[0], Some(address));
        self.says((SERVER, 53), &packet, &mut questions);
        let mut answers = self.answers(&mut questions);
        answers.pop().unwrap().1.map(|(address, _)| address)
    }

    fn connect_name(&mut self, name: &str, port: u16) -> Result<u64, Option<Failure>> {
        let asked = ConnectNameRequest::default()
            .with_name(Text(name))
            .with_port(port);
        let started = self.open::<ConnectNameResponse>(&internet::Request::ConnectName(asked));
        started
            .map(|started| started.connection.raw() ^ 1)
            .map_err(Failure::from_value)
    }
}

#[test]
fn a_name_is_asked_once_and_answered_to_each_question() {
    let mut served = Served::new();
    let mut questions = Questions::default();
    assert!(served.ask_name(&mut questions, 1, "adkos.dev"));
    assert!(served.ask_name(&mut questions, 2, "adkos.dev"));
    assert_eq!(served.answers(&mut questions), []);
    let queries = served.queries();
    assert_eq!(queries.len(), 1);
    let packet = answer(&queries[0], Some(PUBLIC));
    for other in [(SERVER, 54), ([10, 0, 2, 9], 53)] {
        served.says(other, &packet, &mut questions);
        assert_eq!(served.answers(&mut questions), []);
    }
    served.says((SERVER, 53), &packet, &mut questions);
    let found = Ok((PUBLIC.to_vec(), 60));
    let both = [(1, found.clone()), (2, found)];
    assert_eq!(served.answers(&mut questions), both);
    assert_eq!(served.answers(&mut questions), []);
    served.now += 1001;
    assert!(served.ask_name(&mut questions, 3, "adkos.dev."));
    let known = [(3, Ok((PUBLIC.to_vec(), 59)))];
    assert_eq!(served.answers(&mut questions), known);
    assert!(served.queries().is_empty());
}

#[test]
fn a_name_of_the_internet_never_leads_to_the_local_network() {
    let mut served = Served::new();
    let local: [Address; 18] = [
        [192, 0, 0, 1],
        [192, 0, 2, 1],
        [198, 18, 0, 1],
        [198, 19, 255, 255],
        [203, 0, 113, 1],
        [0, 1, 2, 3],
        [10, 0, 0, 1],
        [100, 64, 0, 1],
        [100, 127, 255, 255],
        [127, 0, 0, 1],
        [169, 254, 1, 1],
        [172, 16, 0, 1],
        [172, 31, 255, 255],
        [192, 168, 1, 1],
        [224, 0, 0, 1],
        [240, 0, 0, 1],
        [255; 4],
        GIVEN,
    ];
    let each = if cfg!(miri) { 6 } else { 1 };
    for address in local.into_iter().step_by(each) {
        for name in [
            "adkos.dev",
            "test.adkos.dev",
            "latest",
            "xn--a.home.arpa.dev",
        ] {
            let found = served.leads(name, address);
            if name == "latest" {
                assert_eq!(found, Ok(address.to_vec()));
            } else {
                assert_eq!(found, Err(Failure::NotFound), "{name} {address:?}");
            }
        }
    }
    let public: [Address; 9] = [
        [192, 0, 1, 1],
        [198, 17, 255, 255],
        [198, 20, 0, 1],
        PUBLIC,
        [100, 63, 255, 255],
        [100, 128, 0, 1],
        [172, 32, 0, 1],
        [192, 169, 0, 1],
        [223, 255, 255, 255],
    ];
    for address in public {
        assert_eq!(served.leads("adkos.dev", address), Ok(address.to_vec()));
    }
}

#[test]
fn the_longest_name_is_asked_for() {
    let (long, short) = ("a".repeat(63), "b".repeat(57));
    let name = format!("{long}.{long}.{long}.{short}.dev");
    assert_eq!(name.len(), dns::LONGEST);
    assert_eq!(Served::new().leads(&name, PUBLIC), Ok(PUBLIC.to_vec()));
}

#[test]
fn a_name_of_the_local_network_leads_to_it() {
    let mut served = Served::new();
    for name in [
        "router",
        "a.TEST",
        "nas.home.arpa",
        "nas.lan",
        "b.internal.",
    ] {
        let found = served.leads(name, [192, 168, 1, 9]);
        assert_eq!(found, Ok([192, 168, 1, 9].to_vec()), "{name}");
    }
}

#[test]
fn nobody_is_asked_what_is_no_name_or_of_this_machine() {
    let mut served = Served::new();
    let refused = ["", ".", "a..b", "-a.dev", "a b.dev", "10.0.2.2", "1", "a.1"];
    let missing = [
        "localhost",
        "a.LocalHost",
        "nas.local",
        "a.b.onion",
        "a.invalid.",
    ];
    for (names, failure) in [
        (&refused[..], Failure::Refused),
        (&missing[..], Failure::NotFound),
    ] {
        for name in names {
            let mut questions = Questions::default();
            assert!(served.ask_name(&mut questions, 1, name));
            let answers = served.answers(&mut questions);
            assert_eq!(answers, [(1, Err(failure))], "{name}");
        }
    }
    assert!(served.queries().is_empty());
    assert_eq!(given("onion.dev"), Ok(("onion.dev", Given::Internet)));
}

#[test]
fn a_name_without_an_address_or_an_answer_says_which() {
    let mut served = Served::new();
    let mut questions = Questions::default();
    assert!(served.ask_name(&mut questions, 1, "nowhere.dev"));
    assert!(served.ask_name(&mut questions, 2, "silent.dev"));
    assert_eq!(served.answers(&mut questions), []);
    let queries = served.queries();
    let packet = answer(&queries[0], None);
    served.says((SERVER, 53), &packet, &mut questions);
    let missing = [(1, Err(Failure::NotFound))];
    assert_eq!(served.answers(&mut questions), missing);
    for _ in 0..2 {
        assert_eq!(served.asks_in(&questions), Some(1000));
        served.now += 999;
        assert_eq!(served.answers(&mut questions), []);
        assert!(served.queries().is_empty());
        served.now += 1;
        assert_eq!(served.answers(&mut questions), []);
        assert_eq!(served.queries().len(), 1);
    }
    served.now += 1000;
    let silent = [(2, Err(Failure::TimedOut))];
    assert_eq!(served.answers(&mut questions), silent);
    assert_eq!(served.asks_in(&questions), None);
    assert!(served.queries().is_empty());
}

#[test]
fn a_slow_name_is_found_while_others_are_asked_for() {
    let mut served = Served::new();
    let mut questions = Questions::default();
    assert!(served.ask_name(&mut questions, 1, "slow.dev"));
    assert_eq!(served.answers(&mut questions), []);
    let slow = answer(&served.queries()[0], Some(PUBLIC));
    for call in 2..20 {
        assert!(served.ask_name(&mut questions, call, &format!("fast{call}.dev")));
        assert_eq!(served.answers(&mut questions), []);
        let queries = served.queries();
        assert_eq!(queries.len(), 1);
        let packet = answer(&queries[0], Some(PUBLIC));
        served.says((SERVER, 53), &packet, &mut questions);
        assert_eq!(served.answers(&mut questions)[0].0, call);
    }
    served.says((SERVER, 53), &slow, &mut questions);
    let found = [(1, Ok((PUBLIC.to_vec(), 60)))];
    assert_eq!(served.answers(&mut questions), found);
}

#[test]
fn a_server_that_cannot_tell_is_asked_again() {
    let mut served = Served::new();
    let mut questions = Questions::default();
    assert!(served.ask_name(&mut questions, 1, "adkos.dev"));
    assert_eq!(served.answers(&mut questions), []);
    let query = served.queries().remove(0);
    for (high, low) in [(0x81, 0x82), (0x81, 0x85), (0x83, 0x80)] {
        let mut packet = answer(&query, None);
        (packet[2], packet[3]) = (high, low);
        served.says((SERVER, 53), &packet, &mut questions);
        assert_eq!(served.answers(&mut questions), []);
    }
    served.now += 1000;
    assert_eq!(served.answers(&mut questions), []);
    assert_eq!(served.queries().len(), 1);
    let mut packet = answer(&query, None);
    packet[3] = 0x80;
    served.says((SERVER, 53), &packet, &mut questions);
    let missing = [(1, Err(Failure::NotFound))];
    assert_eq!(served.answers(&mut questions), missing);
}

#[test]
fn without_a_network_or_a_server_it_says_so() {
    let mut served = Served::new();
    let mut questions = Questions::default();
    served.stack = Stack::new(OWN, 1);
    assert!(served.ask_name(&mut questions, 1, "adkos.dev"));
    assert_eq!(served.asks_in(&questions), Some(10_000));
    served.now += 9999;
    assert_eq!(served.answers(&mut questions), []);
    served.now += 1;
    let none = [(1, Err(Failure::NoNetwork))];
    assert_eq!(served.answers(&mut questions), none);
    assert!(served.queries().is_empty());
}

#[test]
fn the_server_that_the_network_gives_is_asked_unless_another_is_set() {
    let mut served = Served::new();
    served.resolver.server = None;
    let mut questions = Questions::default();
    let given = [10, 0, 2, 3];
    let hello = udp_frame((given, GIVEN), (1, 1), b"");
    served.stack.receive(&hello, &mut [0; FRAME]);
    assert!(served.ask_name(&mut questions, 1, "adkos.dev"));
    assert_eq!(served.answers(&mut questions), []);
    let packet = answer(&served.queries()[0], Some(PUBLIC));
    served.says((SERVER, 53), &packet, &mut questions);
    assert_eq!(served.answers(&mut questions), []);
    served.says((given, 53), &packet, &mut questions);
    assert_eq!(served.answers(&mut questions).len(), 1);
}

#[test]
fn a_question_waits_half_a_minute_at_most() {
    let mut served = Served::new();
    let mut questions = Questions::default();
    assert!(served.ask_name(&mut questions, 1, "adkos.dev"));
    for (after, is_answered) in [(29_999, false), (1, true)] {
        served.now += after;
        let way = (&served.stack, &mut served.out, served.now);
        let mut count = 0;
        questions.answer(
            &served.resolver,
            way,
            || None,
            |bytes| {
                count += 1;
                assert_eq!(decoded(bytes), (1, Err(Failure::TimedOut)));
                false
            },
        );
        assert_eq!(count == 1, is_answered);
    }
    assert_eq!(served.answers(&mut questions), []);
}

#[test]
fn a_question_that_grows_old_while_it_is_asked_is_due_then() {
    let mut served = Served::new();
    let mut questions = Questions::default();
    assert!(served.ask_name(&mut questions, 1, "adkos.dev."));
    served.now += 29_500;
    assert_eq!(served.answers(&mut questions), []);
    assert_eq!(served.asks_in(&questions), Some(500));
}

#[test]
fn a_name_that_nobody_waits_for_any_more_is_asked_for_with_the_others() {
    let mut served = Served::new();
    let mut questions = Questions::default();
    assert!(served.ask_name(&mut questions, 1, "first.dev"));
    served.now += 29_700;
    assert_eq!(served.answers(&mut questions), []);
    served.now += 300;
    assert!(served.ask_name(&mut questions, 2, "second.dev"));
    assert_eq!(served.answers(&mut questions).len(), 1);
    assert_eq!(served.queries().len(), 2);
    assert_eq!(served.asks_in(&questions), Some(700));
    served.now += 700;
    assert_eq!(served.answers(&mut questions), []);
    assert_eq!(asked(&served.queries()[0]), "first.dev");
}

#[test]
fn an_answer_that_is_not_taken_is_told_again() {
    let mut served = Served::new();
    served.stack = Stack::new(OWN, 1);
    let mut questions = Questions::default();
    assert!(served.ask_name(&mut questions, 1, "a.local"));
    let way = (&served.stack, &mut served.out, served.now);
    questions.answer(&served.resolver, way, || Some(7), |_| false);
    assert_eq!(served.asks_in(&questions), Some(0));
    let missing = [(1, Err(Failure::NotFound))];
    assert_eq!(served.answers(&mut questions), missing);
    assert_eq!(served.answers(&mut questions), []);
}

#[test]
fn max_questions_wait_and_no_more() {
    let mut served = Served::new();
    let absurd = if cfg!(miri) { 100 } else { 1_000_000 };
    for asks in [MAX_QUESTIONS, MAX_QUESTIONS * 10, absurd] {
        let mut questions = Questions::default();
        let taken = (1..)
            .take(asks)
            .filter(|call| served.ask_name(&mut questions, *call, &format!("a{call}.dev")));
        assert_eq!(taken.count(), MAX_QUESTIONS);
        assert_eq!(served.answers(&mut questions), []);
        let queries = served.queries();
        assert_eq!(queries.len(), MAX_QUESTIONS);
        for query in &queries {
            let packet = answer(query, Some(PUBLIC));
            served.says((SERVER, 53), &packet, &mut questions);
        }
        assert_eq!(served.answers(&mut questions).len(), MAX_QUESTIONS);
        assert!(served.ask_name(&mut questions, 1, "again.dev"));
    }
}

#[test]
fn a_port_that_another_has_is_not_asked_from() {
    let mut stack = leased(Limit::new(0, 1));
    assert!(stack.bind(PROGRAM, ASKS_FROM));
    assert!(Resolver::new(&mut stack, ASKS_FROM).is_none());
    assert!(Resolver::new(&mut stack, ASKS_FROM + 1).is_some());
    assert_eq!(stack.limit(RESOLVER), Limit::new(0, 1));
}

#[test]
fn a_connection_opens_to_a_port_of_a_name() {
    let mut served = Served::outgoing();
    let connection = served.connect_name("adkos.test", 80).unwrap();
    assert_eq!(served.ends(connection), Err(tcp::Failure::Opening));
    let queries = served.after(0);
    assert_eq!(asked(&queries[0]), "adkos.test");
    assert_eq!(served.due_in(), Some(1000));
    assert!(served.after(999).is_empty());
    assert_eq!(served.after(1).len(), 1);
    assert!(!served.is_told(connection));
    let packet = answer(&queries[0], Some(SERVER));
    served.says((SERVER, 53), &packet, &mut Questions::default());
    let frames = served.after(0);
    TcpPeer::take(&mut served.stack, &frames[0]).unwrap();
    assert!(served.is_told(connection));
    let [_, peer] = served.ends(connection).unwrap();
    assert_eq!(peer, (SERVER.to_vec(), 80));
    assert_eq!(served.sockets.names().count(), 0);
}

#[test]
fn a_connection_to_a_name_that_leads_nowhere_says_why() {
    let mut served = Served::outgoing();
    assert_eq!(
        served.connect_name("adkos.dev", 0),
        Err(Some(Failure::Refused))
    );
    assert_eq!(
        served.connect_name("10.0.2.2", 80),
        Err(Some(Failure::Refused))
    );
    let connection = served.connect_name("nas.local", 80).unwrap();
    assert!(served.after(0).is_empty());
    assert!(served.is_told(connection));
    assert_eq!(served.ends(connection), Err(tcp::Failure::NotFound));
    served.service().close(connection);
    let connection = served.connect_name("adkos.dev", 80).unwrap();
    for _ in 0..3 {
        assert_eq!(served.after(0).len(), 1);
        served.now += 1000;
    }
    assert!(served.after(0).is_empty());
    assert_eq!(served.ends(connection), Err(tcp::Failure::TimedOut));
    served.service().close(connection);
    served.stack = Stack::new(OWN, 1);
    served.stack.grant(PROGRAM, Limit::new(2, 0));
    let connection = served.connect_name("adkos.dev", 80).unwrap();
    served.after(0);
    served.after(10_000);
    assert_eq!(served.ends(connection), Err(tcp::Failure::NoNetwork));
}
