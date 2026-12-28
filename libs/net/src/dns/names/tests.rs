extern crate std;

use std::format;
use std::vec::Vec;

use super::{ASK_AGAIN, NAMES, Names, Resolution, TRIES};
use crate::Owner;
use crate::dns;

const ADDRESS: [u8; 4] = [10, 0, 2, 9];
const VICTIM: Owner = 1;
const FLOODER: Owner = 2;

/// The server's answer to the query `id` for `name`: `ADDRESS` for `ttl`
/// seconds, or that there is none.
fn reply(id: u16, name: &[u8], ttl: Option<u32>) -> Vec<u8> {
    let mut packet = std::vec![0; 512];
    let len = dns::query(id, name, &mut packet).unwrap();
    packet.truncate(len);
    packet[2] = 0x81;
    packet[3] = if ttl.is_some() { 0x80 } else { 0x83 };
    if let Some(ttl) = ttl {
        packet[7] = 1;
        packet.extend([0xc0, 12, 0, 1, 0, 1]);
        packet.extend(ttl.to_be_bytes());
        packet.extend([0, 4]);
        packet.extend(ADDRESS);
    }
    packet
}

fn retried(names: &mut Names, now: u64) -> Vec<(u16, Vec<u8>)> {
    let mut sent = Vec::new();
    names.retry(now, |id, name| sent.push((id, name.to_vec())));
    sent
}

fn flood(names: &mut Names, count: usize) {
    for index in 0..count {
        let name = format!("flood-{index}.test");
        names.asked(FLOODER, name.as_bytes(), 2, 0);
    }
}

#[test]
fn a_program_that_asks_for_many_names_never_drops_the_lookup_of_another() {
    for count in [NAMES, NAMES * 10, 10_000] {
        let mut names = Names::new();
        names.asked(VICTIM, b"adkos.test", 1, 0);
        flood(&mut names, count);
        assert_eq!(
            names.known(VICTIM, b"adkos.test", 0),
            Some(Resolution::Waiting),
            "after {count} names"
        );
        names.answered(&reply(1, b"adkos.test", Some(60)), 0);
        flood(&mut names, count);
        assert_eq!(
            names.known(VICTIM, b"adkos.test", 0),
            Some(Resolution::Known(ADDRESS)),
            "after {count} names"
        );
        assert_eq!(retried(&mut names, ASK_AGAIN).len(), NAMES);
    }
}

#[test]
fn more_programs_than_names_each_ask_once_and_all_get_their_answer() {
    let mut names = Names::new();
    let programs = Owner::try_from(NAMES * 10).unwrap();
    let name = |owner: Owner| format!("host-{owner}.test");
    for owner in 0..programs {
        names.asked(owner, name(owner).as_bytes(), owner, 0);
    }
    for owner in 0..programs {
        let known = names.known(owner, name(owner).as_bytes(), 0);
        assert_eq!(known, Some(Resolution::Waiting), "{owner}");
        names.answered(&reply(owner, name(owner).as_bytes(), Some(60)), 0);
    }
    for owner in 0..programs {
        let known = names.known(owner, name(owner).as_bytes(), 0);
        assert_eq!(known, Some(Resolution::Known(ADDRESS)), "{owner}");
    }
}

#[test]
fn a_program_keeps_its_newest_names() {
    let mut names = Names::new();
    flood(&mut names, NAMES);
    names.asked(FLOODER, b"flood-0.test", 2, 0);
    names.asked(FLOODER, b"last.test", 3, 0);
    let known = |name: &[u8]| names.known(FLOODER, name, 0);
    assert_eq!(known(b"flood-1.test"), None);
    assert_eq!(known(b"flood-0.test"), Some(Resolution::Waiting));
    assert_eq!(known(b"flood-2.test"), Some(Resolution::Waiting));
    assert_eq!(known(b"last.test"), Some(Resolution::Waiting));
}

#[test]
fn a_program_learns_nothing_of_the_names_of_another() {
    let mut names = Names::new();
    names.asked(VICTIM, b"adkos.test", 1, 0);
    assert_eq!(names.known(FLOODER, b"adkos.test", 0), None);
    names.answered(&reply(1, b"adkos.test", Some(60)), 0);
    assert_eq!(names.known(FLOODER, b"adkos.test", 0), None);
    names.asked(FLOODER, b"adkos.test", 2, 0);
    names.forget(FLOODER);
    assert_eq!(names.known(FLOODER, b"adkos.test", 0), None);
    assert_eq!(
        names.known(VICTIM, b"adkos.test", 0),
        Some(Resolution::Known(ADDRESS))
    );
    names.clear();
    assert_eq!(names.known(VICTIM, b"adkos.test", 0), None);
}

#[test]
fn an_answer_is_remembered_between_five_seconds_and_an_hour() {
    for (ttl, until) in [
        (Some(0), 5000),
        (Some(60), 60_000),
        (Some(u32::MAX), 3_600_000),
        (None, 5000),
    ] {
        let mut names = Names::new();
        names.asked(VICTIM, b"adkos.test", 1, 0);
        names.answered(&reply(2, b"adkos.test", ttl), 0);
        assert_eq!(
            names.known(VICTIM, b"adkos.test", 0),
            Some(Resolution::Waiting)
        );
        names.answered(&reply(1, b"adkos.test", ttl), 0);
        let expected = if ttl.is_some() {
            Resolution::Known(ADDRESS)
        } else {
            Resolution::Missing
        };
        let known = |now| names.known(VICTIM, b"adkos.test", now);
        assert_eq!(known(until - 1), Some(expected), "{ttl:?}");
        assert_eq!(known(until), None, "{ttl:?}");
    }
}

#[test]
fn a_query_is_sent_again_each_second_and_then_given_up() {
    let mut names = Names::new();
    names.asked(VICTIM, b"adkos.test", 1, 0);
    let mut now = 0;
    for _ in 1..TRIES {
        assert_eq!(retried(&mut names, now + ASK_AGAIN - 1), []);
        now += ASK_AGAIN;
        assert_eq!(retried(&mut names, now), [(1, b"adkos.test".to_vec())]);
    }
    let known = names.known(VICTIM, b"adkos.test", now);
    assert_eq!(known, Some(Resolution::Waiting));
    now += ASK_AGAIN;
    assert_eq!(retried(&mut names, now), []);
    let known = names.known(VICTIM, b"adkos.test", now);
    assert_eq!(known, Some(Resolution::Missing));
}
