extern crate std;

use std::format;
use std::vec::Vec;

use super::{ASK_AGAIN, NAMES, Names, Resolution, TRIES};
use crate::dns;

const ADDRESS: [u8; 4] = [10, 0, 2, 9];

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
        names.asked(name.as_bytes(), 2, 0);
    }
}

#[test]
fn a_program_that_asks_for_many_names_keeps_only_the_newest() {
    let absurd = if cfg!(miri) { 1_000 } else { 1_000_000 };
    for count in [NAMES, NAMES * 10, absurd] {
        let mut names = Names::new();
        flood(&mut names, count);
        assert_eq!(retried(&mut names, ASK_AGAIN).len(), NAMES);
        let known = |index| names.known(format!("flood-{index}.test").as_bytes(), 0);
        assert_eq!(known(count - NAMES), Some(Resolution::Waiting), "{count}");
        if count > NAMES {
            assert_eq!(known(count - NAMES - 1), None, "{count}");
        }
    }
}

#[test]
fn a_name_that_waits_for_its_answer_is_kept_while_others_come_and_go() {
    let mut names = Names::new();
    names.asked(b"slow.test", 1, 0);
    for index in 0..NAMES * 10 {
        let name = format!("fast-{index}.test");
        names.asked(name.as_bytes(), 2, 0);
        names.answered(&reply(2, name.as_bytes(), Some(60)), 0);
    }
    assert_eq!(names.known(b"slow.test", 0), Some(Resolution::Waiting));
    names.answered(&reply(1, b"slow.test", Some(60)), 0);
    let found = Some(Resolution::Known(ADDRESS, 60_000));
    assert_eq!(names.known(b"slow.test", 0), found);
}

#[test]
fn a_name_asked_for_again_is_the_newest_and_takes_no_more_room() {
    let mut names = Names::new();
    flood(&mut names, NAMES);
    names.asked(b"flood-0.test", 2, 0);
    names.asked(b"last.test", 3, 0);
    for (name, known) in [
        (&b"flood-1.test"[..], None),
        (b"flood-0.test", Some(Resolution::Waiting)),
        (b"flood-2.test", Some(Resolution::Waiting)),
        (b"last.test", Some(Resolution::Waiting)),
    ] {
        assert_eq!(names.known(name, 0), known);
    }
    names.clear();
    assert_eq!(names.known(b"last.test", 0), None);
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
        names.asked(b"adkos.test", 1, 0);
        names.answered(&reply(2, b"adkos.test", ttl), 0);
        assert_eq!(names.known(b"adkos.test", 0), Some(Resolution::Waiting));
        names.answered(&reply(1, b"adkos.test", ttl), 0);
        let expected = |left| match ttl {
            Some(_) => Some(Resolution::Known(ADDRESS, left)),
            None => Some(Resolution::Missing),
        };
        let known = |now| names.known(b"adkos.test", now);
        assert_eq!(known(0), expected(until), "{ttl:?}");
        assert_eq!(known(until - 1), expected(1), "{ttl:?}");
        assert_eq!(known(until), None, "{ttl:?}");
    }
}

#[test]
fn a_query_is_sent_again_each_second_and_then_given_up() {
    let mut names = Names::new();
    names.asked(b"adkos.test", 1, 0);
    let mut now = 0;
    for _ in 1..TRIES {
        assert_eq!(retried(&mut names, now + ASK_AGAIN - 1), []);
        now += ASK_AGAIN;
        assert_eq!(retried(&mut names, now), [(1, b"adkos.test".to_vec())]);
    }
    let known = names.known(b"adkos.test", now);
    assert_eq!(known, Some(Resolution::Waiting));
    now += ASK_AGAIN;
    assert_eq!(retried(&mut names, now), []);
    let known = names.known(b"adkos.test", now);
    assert_eq!(known, Some(Resolution::Unanswered));
    assert_eq!(names.known(b"adkos.test", now + 5000), None);
}

#[test]
fn a_name_that_waits_is_due_with_the_first_query_to_send_again() {
    let mut names = Names::new();
    names.asked(b"first.test", 1, 0);
    names.asked(b"second.test", 2, 300);
    assert_eq!(names.due(b"second.test"), Some(ASK_AGAIN));
    assert_eq!(names.due(b"third.test"), None);
    assert_eq!(retried(&mut names, ASK_AGAIN).len(), 1);
    assert_eq!(names.due(b"first.test"), Some(300 + ASK_AGAIN));
    for name in [b"first.test".as_slice(), b"second.test"] {
        names.0.retain(|each| each.text != name);
        assert_eq!(names.due(name), None);
    }
}
