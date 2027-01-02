//! Messages with several handles: sent whole or not at all, counted in the
//! sender's quota until they arrive, and never stuck at a receiver.

use super::super::fuzz::Random;
use super::*;

const LIST: u64 = 0x7000;

/// Handles of `id` to the console that may be sent, `count` of them.
fn consoles(system: &mut System, id: u32, count: usize) -> Vec<u64> {
    let grant = |_| system.grant(id, Object::Console, Rights::ALL).unwrap();
    (0..count).map(grant).collect()
}

fn spare(system: &System, id: u32) -> usize {
    system.processes[id].handles.with(|handles| handles.spare())
}

fn held(system: &System, id: u32) -> usize {
    system.processes[id].handles.with(|handles| handles.held())
}

/// `B` receives with room for `count` handles, and what came, if any did.
fn receive(system: &mut System, user: &mut User, count: usize) -> u64 {
    let (word, list) = (message::word(16, count), if count == 0 { 0 } else { LIST });
    call(system, user, B, call::RECEIVE, [0, 0x3000, word, list])
}

#[test]
fn a_message_carries_up_to_sixteen_handles_in_order() {
    for count in [0, 1, 2, MAX_MESSAGE_HANDLES] {
        let (mut system, mut user) = connected();
        let objects: Vec<_> = (0..count).map(|_| system.channel()[0]).collect();
        let sent: Vec<_> = objects
            .iter()
            .map(|&object| system.grant(A, object, Rights::ALL).unwrap())
            .collect();
        assert_eq!(send_listed(&mut system, &mut user, A, (1, 4), &sent), 4);
        let came = receive(&mut system, &mut user, MAX_MESSAGE_HANDLES);
        assert_eq!(message::counts(came), Some((4, count)));
        let numbers = words::<MAX_MESSAGE_HANDLES>(&user, LIST);
        let handles = &system.processes[B].handles;
        let came = numbers
            .iter()
            .take(count)
            .filter_map(|&number| handles.with(|table| table.get(number)));
        let expected = objects
            .iter()
            .map(|&object| (object, Rights::ALL.with(Rights::PROTOCOL)));
        assert!(came.eq(expected));
        for handle in sent {
            assert_eq!(
                call(&mut system, &mut user, A, call::CLOSE, [handle, 0, 0, 0]),
                Error::BadHandle.code()
            );
        }
    }
}

#[test]
fn a_refused_message_leaves_every_handle_with_its_sender() {
    let (mut system, mut user) = connected();
    let good = consoles(&mut system, A, 2);
    let kept = system.grant(A, Object::Console, Rights::WRITE).unwrap();
    let before = (
        held(&system, A),
        spare(&system, A),
        system.processes[A].messages,
    );
    for (last, refused) in [
        (good[0], Error::AccessDenied),
        (1, Error::AccessDenied),
        (kept, Error::AccessDenied),
        (NO_HANDLE, Error::BadHandle),
        (kept + 1, Error::BadHandle),
    ] {
        let list = [good[0], good[1], last];
        let sent = send_listed(&mut system, &mut user, A, (1, 4), &list);
        assert_eq!(sent, refused.code(), "{last}");
    }
    store(&mut user, LIST, &good);
    user.unreadable_from = Some(0x8000);
    let word = message::word(4, 2);
    for (address, list) in [(0x2000, 0x8000), (0x8000, LIST)] {
        let sent = [1, address, word, list];
        assert_eq!(
            call(&mut system, &mut user, A, call::SEND, sent),
            Error::BadAddress.code()
        );
    }
    user.unreadable_from = None;
    assert_eq!(
        (
            held(&system, A),
            spare(&system, A),
            system.processes[A].messages
        ),
        before
    );
    assert_eq!(receive(&mut system, &mut user, 0), Error::WouldBlock.code());
}

#[test]
fn a_word_far_past_sixteen_handles_or_with_a_reserved_bit_is_refused() {
    let (mut system, mut user) = connected();
    for number in [call::SEND, call::RECEIVE] {
        for (word, list) in [
            (message::word(4, MAX_MESSAGE_HANDLES + 1), LIST),
            (message::word(4, MAX_MESSAGE_HANDLES * 10), LIST),
            (message::word(4, usize::MAX), LIST),
            (message::word(4, 1) | 1 << 13, LIST),
            (message::word(4, 1) | 1 << 19, LIST),
            (message::word(4, 1) | 1 << 32, LIST),
            (message::word(4, 0), LIST),
        ] {
            let arguments = [1, 0x2000, word, list];
            assert_eq!(
                call(&mut system, &mut user, A, number, arguments),
                Error::BadCall.code(),
                "{word:#x}"
            );
        }
    }
}

#[test]
fn handles_on_their_way_count_in_the_senders_quota_until_received_or_discarded() {
    let (mut system, mut user) = connected();
    let room = spare(&system, A);
    let mut taken = 0;
    for _ in 0..2 {
        let handles = consoles(&mut system, A, 4);
        assert_eq!(send_listed(&mut system, &mut user, A, (1, 1), &handles), 1);
        taken += 4;
        assert_eq!(spare(&system, A), room - taken);
    }
    assert_eq!(receive(&mut system, &mut user, 4), message::word(1, 4));
    assert_eq!(spare(&system, A), room - 4);
    let discard = [0, 0, 0, 0];
    assert_eq!(call(&mut system, &mut user, B, call::DISCARD, discard), 0);
    assert_eq!(spare(&system, A), room);
    assert_eq!(held(&system, B), 5);
}

#[test]
fn a_receiver_without_room_loses_nothing_and_discards_to_go_on() {
    let (mut system, mut user) = connected();
    let lent = system.channel();
    let ends = lent.map(|end| system.grant(A, end, Rights::ALL).unwrap());
    let live = system.live();
    assert_eq!(send_listed(&mut system, &mut user, A, (1, 1), &ends), 1);
    assert_eq!(send_listed(&mut system, &mut user, A, (1, 2), &[]), 2);
    let full = Error::NoMemory.code();
    assert_eq!(receive(&mut system, &mut user, 0), full);
    assert_eq!(receive(&mut system, &mut user, 1), full);
    let free = spare(&system, B);
    let filled = consoles(&mut system, B, free - 1);
    assert_eq!(receive(&mut system, &mut user, 2), full);
    assert_eq!((spare(&system, B), system.live()), (1, live));
    let discard = [0, 0, 0, 0];
    assert_eq!(call(&mut system, &mut user, B, call::DISCARD, discard), 0);
    assert_eq!(system.live().1, live.1 - 1);
    assert_eq!(receive(&mut system, &mut user, 0), 2);
    assert_eq!(
        call(&mut system, &mut user, B, call::DISCARD, discard),
        Error::WouldBlock.code()
    );
    assert_eq!(
        call(
            &mut system,
            &mut user,
            B,
            call::DISCARD,
            [filled[0], 0, 0, 0]
        ),
        Error::WrongObject.code()
    );
    system.remove(A);
    assert_eq!(
        call(&mut system, &mut user, B, call::DISCARD, discard),
        Error::PeerClosed.code()
    );
}

#[test]
fn a_list_that_cannot_be_written_leaves_the_message_and_its_handles_queued() {
    let (mut system, mut user) = connected();
    let handles = consoles(&mut system, A, 2);
    assert_eq!(send_listed(&mut system, &mut user, A, (1, 4), &handles), 4);
    let before = held(&system, B);
    let unwritable = [0, 0x3000, message::word(16, 2), 0x10];
    assert_eq!(
        call(&mut system, &mut user, B, call::RECEIVE, unwritable),
        Error::BadAddress.code()
    );
    assert_eq!(held(&system, B), before);
    assert_eq!(receive(&mut system, &mut user, 2), message::word(4, 2));
    assert_eq!(held(&system, B), before + 2);
}

#[test]
fn a_handle_that_expires_on_its_way_leaves_its_place_and_no_room_is_asked_for_it() {
    let (mut system, mut user) = connected();
    let handles = consoles(&mut system, A, 3);
    let narrow = [handles[1], rights::TRANSFER, 100, 0];
    assert_eq!(call(&mut system, &mut user, A, call::NARROW, narrow), 0);
    let room = spare(&system, A);
    assert_eq!(send_listed(&mut system, &mut user, A, (1, 4), &handles), 4);
    user.now = 10;
    let free = spare(&system, B);
    consoles(&mut system, B, free - 2);
    assert_eq!(receive(&mut system, &mut user, 3), message::word(4, 3));
    let [first, gone, last] = words(&user, LIST);
    assert_eq!(gone, NO_HANDLE);
    assert!(first != last && ![first, last].contains(&NO_HANDLE));
    assert_eq!((spare(&system, A), spare(&system, B)), (room + 3, 0));
}

#[test]
fn handles_an_ended_child_left_on_their_way_stay_charged_to_its_parent() {
    let (mut system, mut user, launcher) = launcher();
    let room = spare(&system, A);
    let (process, talk) = split(launch(&mut system, &mut user, launcher, (0x2000, 5), 60));
    let child = FIRST_LAUNCHED;
    let handles = consoles(&mut system, child, 2);
    assert_eq!(
        send_listed(&mut system, &mut user, child, (0, 1), &handles),
        1
    );
    system.finish(child, crate::UserRun::default());
    let own = 2;
    assert_eq!(spare(&system, A), room - own - 2);
    let word = message::word(8, 2);
    let received = [talk, 0x3000, word, LIST];
    assert_eq!(
        call(&mut system, &mut user, A, call::RECEIVE, received),
        message::word(1, 2)
    );
    for handle in words::<2>(&user, LIST).into_iter().chain([process, talk]) {
        call(&mut system, &mut user, A, call::CLOSE, [handle, 0, 0, 0]);
    }
    assert_eq!(spare(&system, A), room);
}

#[test]
fn a_full_process_receives_the_handles_still_charged_to_it() {
    let (mut system, mut user, launcher) = launcher();
    let (_, talk) = split(launch(&mut system, &mut user, launcher, (0x2000, 5), 60));
    let handles = consoles(&mut system, FIRST_LAUNCHED, 2);
    let sent = send_listed(&mut system, &mut user, FIRST_LAUNCHED, (0, 1), &handles);
    assert_eq!(sent, 1);
    system.finish(FIRST_LAUNCHED, crate::UserRun::default());
    let [near, far] = system
        .channel()
        .map(|end| system.grant(A, end, Rights::ALL).unwrap());
    let handles = consoles(&mut system, A, 3);
    let sent = send_listed(&mut system, &mut user, A, (near, 1), &handles);
    assert_eq!(sent, 1);
    let free = spare(&system, A);
    consoles(&mut system, A, free);
    for (from, count) in [(far, 3), (talk, 2)] {
        let received = [from, 0x3000, message::word(8, count), LIST];
        let came = call(&mut system, &mut user, A, call::RECEIVE, received);
        assert_eq!(came, message::word(1, count));
        assert_eq!(spare(&system, A), 0);
        let (held, limit) = system.processes[A]
            .handles
            .with(|handles| (handles.held(), handles.limit()));
        assert!(held <= limit);
    }
}

#[test]
fn an_expired_handle_of_an_ended_child_goes_back_to_its_parents_quota() {
    let (mut system, mut user, launcher) = launcher();
    let room = spare(&system, A);
    let (process, talk) = split(launch(&mut system, &mut user, launcher, (0x2000, 5), 60));
    let child = FIRST_LAUNCHED;
    let brief = consoles(&mut system, child, 1);
    let narrow = [brief[0], rights::TRANSFER, 100, 0];
    assert_eq!(call(&mut system, &mut user, child, call::NARROW, narrow), 0);
    let sent = send_listed(&mut system, &mut user, child, (0, 1), &brief);
    assert_eq!(sent, 1);
    user.now = 20;
    call(&mut system, &mut user, A, call::VERSION, [0; 4]);
    system.finish(child, crate::UserRun::default());
    let discard = [talk, 0, 0, 0];
    assert_eq!(call(&mut system, &mut user, A, call::DISCARD, discard), 0);
    for handle in [process, talk] {
        call(&mut system, &mut user, A, call::CLOSE, [handle, 0, 0, 0]);
    }
    assert_eq!(spare(&system, A), room);
}

#[test]
fn a_discarded_message_frees_its_cycles_and_gives_its_slot_back() {
    let (mut system, mut user) = connected();
    let (live, room) = (system.live(), spare(&system, A));
    let [(near, inner), (other, last)] = [(); 2].map(|()| {
        let [one, two] = system.channel();
        let mut grant = |end| system.grant(A, end, Rights::ALL).unwrap();
        (grant(one), grant(two))
    });
    for (through, carried) in [(near, &[last][..]), (other, &[inner]), (1, &[near, other])] {
        let sent = send_listed(&mut system, &mut user, A, (through, 1), carried);
        assert_eq!(sent, 1);
    }
    let writer = [0, rights::WRITE, FOREVER, 0];
    let discard = [0, 0, 0, 0];
    assert_eq!(call(&mut system, &mut user, B, call::DISCARD, discard), 0);
    assert_eq!((system.live(), spare(&system, A)), (live, room));
    assert_eq!(system.processes[A].spare.len(), 1);
    assert_eq!(call(&mut system, &mut user, B, call::NARROW, writer), 0);
    assert_eq!(
        call(&mut system, &mut user, B, call::DISCARD, discard),
        Error::AccessDenied.code()
    );
}

#[test]
fn every_channel_in_a_message_outlives_a_collection() {
    let (mut system, mut user) = connected();
    let mut list = consoles(&mut system, A, 1);
    let mut pair = || {
        system
            .channel()
            .map(|end| system.grant(A, end, Rights::ALL).unwrap())
    };
    let ([near, far], [lone, _]) = (pair(), pair());
    list.extend([near, far]);
    assert_eq!(send_listed(&mut system, &mut user, A, (1, 1), &list), 1);
    call(&mut system, &mut user, A, call::CLOSE, [lone, 0, 0, 0]);
    assert_eq!(receive(&mut system, &mut user, 3), message::word(1, 3));
    let [_, near, _] = words(&user, LIST);
    let sent = [near, 0x2000, 1, 0];
    assert_eq!(call(&mut system, &mut user, B, call::SEND, sent), 1);
}

#[test]
fn every_handle_in_a_message_expires_at_its_own_time() {
    let (mut system, mut user) = connected();
    let handles = consoles(&mut system, A, 3);
    for (handle, until) in [(handles[1], 200), (handles[2], 100)] {
        let narrow = [handle, rights::TRANSFER, until, 0];
        assert_eq!(call(&mut system, &mut user, A, call::NARROW, narrow), 0);
    }
    assert_eq!(send_listed(&mut system, &mut user, A, (1, 1), &handles), 1);
    for now in [10, 110] {
        user.now = now;
        call(&mut system, &mut user, A, call::VERSION, [0; 4]);
    }
    assert_eq!(receive(&mut system, &mut user, 3), message::word(1, 3));
    let [first, brief, briefer] = words(&user, LIST);
    assert_ne!(first, NO_HANDLE);
    assert_eq!([brief, briefer], [NO_HANDLE; 2]);
}

/// The handles in messages process `id` sent that nobody received yet.
fn on_their_way(system: &System, id: u32) -> usize {
    let count = |channel: &Channel| -> usize {
        let queued = channel.inbox.iter().flatten();
        let sent = queued.filter(|message| message.sender.is_some_and(|(from, _)| from == id));
        sent.map(|message| message.handles.len()).sum()
    };
    let channels = system.channels.iter().flatten();
    channels
        .map(|channel| channel.with(|channel| count(channel)))
        .sum()
}

/// A handle `id` holds, or now and then a number it does not hold.
fn any_handle(random: &mut Random, system: &System, id: u32) -> u64 {
    let slot = random.next() % 12;
    let handle = system.processes[id]
        .handles
        .with(|handles| handles.in_slot(slot));
    handle.unwrap_or(slot)
}

#[test]
fn random_messages_never_lose_a_handle_or_a_quota() {
    const ROUNDS: usize = if cfg!(miri) { 80 } else { 100_000 };
    let (mut system, mut user) = system();
    system.remove(A);
    let quota = Quota {
        handles: 24,
        ..QUOTA
    };
    for id in [A, B] {
        assert!(system.create(id, quota));
    }
    let mut random = Random(0x9e37_79b9_7f4a_7c15);
    let mut carried = [0_usize; MAX_MESSAGE_HANDLES + 1];
    for _ in 0..ROUNDS {
        let id = random.pick(&[A, B]);
        if held(&system, id) == 0 {
            let [one, other] = system.channel();
            for (id, end) in [(A, one), (B, other)] {
                if system.grant(id, end, Rights::ALL).is_none() {
                    system.retain(end);
                    system.release(end);
                }
            }
        }
        let handle = any_handle(&mut random, &system, id);
        let count = random.pick(&[0, 1, 2, 3, MAX_MESSAGE_HANDLES]);
        let list = if count == 0 { 0 } else { LIST };
        let word = message::word(4, count);
        let (number, arguments) = match random.next() % 16 {
            0..6 => {
                let wanted: Vec<_> = (0..count)
                    .map(|_| any_handle(&mut random, &system, id))
                    .collect();
                store(&mut user, LIST, &wanted);
                (call::SEND, [handle, 0x2000, word, list])
            }
            6..10 => (call::RECEIVE, [handle, 0x3000, word, list]),
            10 => (call::DISCARD, [handle, 0, 0, 0]),
            11 => (call::CLOSE, [handle, 0, 0, 0]),
            12 => (call::NARROW, [handle, 11, user.now + 5, 0]),
            13 => (call::CHANNEL, [0; 4]),
            14 => (call::SHARE, [PAGE, 0, 0, 0]),
            _ => (call::DUPLICATE, [handle, 13, FOREVER, 0]),
        };
        user.now += random.next() % 2;
        let result = call(&mut system, &mut user, id, number, arguments);
        if number == call::SEND && Error::decode(result).is_ok() {
            carried[count] += 1;
        }
        user.audit.clear();
        assert!(waiters_match(&system));
        for id in [A, B] {
            let limit = system.processes[id].handles.with(|handles| handles.limit());
            assert!(held(&system, id) <= limit);
            assert_eq!(limit + on_their_way(&system, id), 24);
        }
    }
    assert!(
        cfg!(miri) || carried[..4].iter().all(|&count| count > 100),
        "{carried:?}"
    );
    for id in [A, B] {
        system.finish(id, crate::UserRun::default());
    }
    assert_eq!(system.live(), (0, 0));
    assert!(system.memories.iter().all(Option::is_none));
}

/// A flood of messages with more handles than a server takes never reaches
/// it: each fails when sent, its sender keeps the handles, and the server,
/// with no handle quota to spare, goes on answering another client.
#[test]
fn a_receiver_that_takes_fewer_handles_never_sees_more() {
    let (mut system, mut user) = connected();
    let [server, client] = system.channel();
    let both = Rights::READ.with(Rights::WRITE);
    assert_eq!(system.grant(B, server, both), Some(1));
    let other = system.grant(A, client, both).unwrap();
    let limit = |system: &mut System, user: &mut User, id, handle, most| {
        call(system, user, id, call::ADMIT, [handle, most, 0, 0])
    };
    let flood = if cfg!(miri) { 10 } else { 100 };
    for most in [1, 0] {
        assert_eq!(limit(&mut system, &mut user, B, 0, most), 0);
        let room = usize::try_from(most).unwrap();
        for over in [room + 1, MAX_MESSAGE_HANDLES] {
            let list = consoles(&mut system, A, over);
            let before = (held(&system, A), spare(&system, A), held(&system, B));
            for _ in 0..flood {
                let sent = send_listed(&mut system, &mut user, A, (1, 4), &list);
                assert_eq!(sent, Error::AccessDenied.code());
            }
            let after = (held(&system, A), spare(&system, A), held(&system, B));
            assert_eq!(before, after);
            for handle in list {
                call(&mut system, &mut user, A, call::CLOSE, [handle, 0, 0, 0]);
            }
        }
        let within = consoles(&mut system, A, room);
        assert_eq!(
            send_listed(&mut system, &mut user, A, (1, 4), &within),
            4,
            "what the server takes still arrives"
        );
        let came = receive(&mut system, &mut user, room);
        assert_eq!(message::counts(came), Some((4, room)));
        let free = consoles(&mut system, A, MAX_MESSAGE_HANDLES);
        let sent = send_listed(&mut system, &mut user, A, (other, 4), &free);
        assert_eq!(sent, 4, "another end keeps its own limit");
        call(&mut system, &mut user, B, call::DISCARD, [1, 0, 0, 0]);
    }
}

#[test]
fn only_who_receives_sets_a_limit_and_for_its_own_end_alone() {
    let (mut system, mut user) = connected();
    let [writer, _reader] = system.channel();
    let blind = system.grant(B, writer, Rights::WRITE).unwrap();
    let console = system.grant(B, Object::Console, Rights::ALL).unwrap();
    let top = MAX_MESSAGE_HANDLES as u64;
    for (handle, most, refused) in [
        (0, top + 1, Error::BadCall),
        (0, u64::MAX, Error::BadCall),
        (0, 1 << 32, Error::BadCall),
        (blind, 0, Error::AccessDenied),
        (console, 0, Error::WrongObject),
        (console + 1, 0, Error::BadHandle),
    ] {
        assert_eq!(
            call(&mut system, &mut user, B, call::ADMIT, [handle, most, 0, 0]),
            refused.code()
        );
    }
    assert_eq!(
        call(&mut system, &mut user, B, call::ADMIT, [0, 0, 0, 0]),
        0
    );
    let list = consoles(&mut system, B, 1);
    assert_eq!(send_listed(&mut system, &mut user, B, (0, 4), &list), 4);
}

/// An end keeps its limit when it moves to another process, which may set
/// another.
#[test]
fn a_limit_stays_with_an_end_that_moves() {
    let (mut system, mut user) = connected();
    let [end, peer] = system.channel();
    let end = system.grant(A, end, Rights::ALL).unwrap();
    let peer = system.grant(A, peer, Rights::WRITE).unwrap();
    let limit = [end, 0, 0, 0];
    assert_eq!(call(&mut system, &mut user, A, call::ADMIT, limit), 0);
    let sent = send_listed(&mut system, &mut user, A, (1, 4), &[end]);
    assert_eq!(sent, 4);
    receive(&mut system, &mut user, 1);
    let [moved] = words::<1>(&user, LIST);
    let one = consoles(&mut system, A, 1);
    let sent = send_listed(&mut system, &mut user, A, (peer, 4), &one);
    assert_eq!(sent, Error::AccessDenied.code());
    let limit = [moved, 1, 0, 0];
    assert_eq!(call(&mut system, &mut user, B, call::ADMIT, limit), 0);
    let sent = send_listed(&mut system, &mut user, A, (peer, 4), &one);
    assert_eq!(sent, 4);
}

/// A limit leaves what was sent before it as it was, and may be raised again.
#[test]
fn a_limit_acts_on_what_is_sent_after_it() {
    let (mut system, mut user) = connected();
    let limit = |system: &mut System, user: &mut User, most| {
        call(system, user, B, call::ADMIT, [0, most, 0, 0])
    };
    let early = consoles(&mut system, A, 2);
    assert_eq!(send_listed(&mut system, &mut user, A, (1, 4), &early), 4);
    assert_eq!(limit(&mut system, &mut user, 0), 0);
    let late = consoles(&mut system, A, 2);
    let sent = send_listed(&mut system, &mut user, A, (1, 4), &late);
    assert_eq!(sent, Error::AccessDenied.code());
    let came = receive(&mut system, &mut user, MAX_MESSAGE_HANDLES);
    assert_eq!(message::counts(came), Some((4, 2)));
    let top = MAX_MESSAGE_HANDLES as u64;
    assert_eq!(limit(&mut system, &mut user, top), 0);
    assert_eq!(send_listed(&mut system, &mut user, A, (1, 4), &late), 4);
}
