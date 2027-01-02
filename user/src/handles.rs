//! Test mode's proof that this machine's kernel refuses a program that
//! abuses its handles. `selftest` makes a channel and a page of shared
//! memory of its own and then tries a handle it was never given, one it
//! moved, one it closed and one that expired, more rights than a handle has,
//! a handle on an object of another kind, more messages than one sender may
//! queue in a channel, more handles than the receiver takes and more than it
//! may hold, each of which must
//! fail with the error the interface gives for it. A copy asked to outlive
//! its handle must end with it, and a message must arrive with the protocol
//! rights left to the handle it was sent through. A wait set must report a
//! message once, and nothing of a handle that was closed. It touches no handle it was started with.
//! Not covered: the size of the handle quota, only that there is one, and
//! the message, memory and program quotas.
//!
//! Attack: none, reads back only what it sent itself, on objects it made

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use adkos::wait_set::{Events, READABLE, WaitSet};
use adkos::{
    Arrived, CHANNEL_DEPTH, Error, MAX_MESSAGE_HANDLES, NO_HANDLE, PAGE, Sealed, Shared, channel,
    close, deadline, discard, duplicate, duplicate_until, fill, limit_handles, narrow, receive,
    receive_handles, release, rights, send, send_handles, share, sleep,
};

/// More handles than any program may hold.
const MOST_TRIED: usize = 1 << 14;
/// How long a handle lent for a moment lasts, in milliseconds: the longer
/// ones are for a machine too slow to copy it before a shorter one ends.
const MOMENTS: [u64; 3] = [20, 200, 2000];

/// What the abuses are tried on: the two ends of a channel, which cannot be
/// copied, and a page of memory, whose handle has every right.
struct Own {
    left: u64,
    right: u64,
    memory: u64,
}

/// Whether the kernel refused an abuse.
type Refused = fn(&Own) -> bool;

/// How the kernel did, as the report's `handles` proof: `failed:` names the
/// first abuse it did not refuse as it should.
#[must_use]
pub fn proof() -> String {
    let Ok(memory) = share(PAGE) else {
        return String::from("untested: no memory to try them on");
    };
    let Ok((left, right)) = channel() else {
        release(memory);
        return String::from("untested: no channel to try them on");
    };
    let own = Own {
        left,
        right,
        memory,
    };
    let checks: [(&str, Refused); 13] = [
        ("a forged handle", forged_is_refused),
        ("a moved handle", moved_is_refused),
        ("a message sent in part", messages_go_whole),
        ("a closed handle", closed_is_refused),
        ("an expired handle", expired_is_refused),
        ("wider rights", rights_never_widen),
        ("wider protocol rights", protocol_rights_arrive_narrowed),
        ("another kind of object", kinds_never_mix),
        ("a wait on a closed handle", waits_end_with_their_handle),
        (
            "more messages than a sender may queue",
            messages_stay_within_depth,
        ),
        ("more handles than a limit", handles_stay_within_a_limit),
        ("more handles than a receiver takes", receivers_set_a_limit),
        ("writes to sealed memory", sealed_memory_stays_as_it_was),
    ];
    let failed = checks.into_iter().find(|(_, refused)| !refused(&own));
    [left, right, memory].into_iter().for_each(release);
    match failed {
        Some((name, _)) => format!("failed: {name}"),
        None => String::from(
            "attack: forged, moved, closed and expired handles refused; rights and limits held",
        ),
    }
}

/// Whether the kernel answers that the program does not hold `handle`.
fn is_gone(handle: u64) -> bool {
    fill(handle, 0, b"gone") == Err(Error::BadHandle)
}

/// Whether `refused` holds for a copy of `handle` with only `rights`, which
/// is still there to close afterwards.
fn with(handle: u64, rights: u64, refused: impl Fn(u64) -> bool) -> bool {
    duplicate(handle, rights).is_ok_and(|copy| {
        let refused = refused(copy);
        close(copy) == Ok(0) && refused
    })
}

/// Handles past any the program holds, and one of its own with a bit changed
/// that a kernel which cut the number short would not see.
fn forged_is_refused(own: &Own) -> bool {
    let cut = [16, 31, 32, 63].map(|bit| own.memory ^ 1 << bit);
    cut.into_iter()
        .chain([MOST_TRIED as u64, NO_HANDLE, u64::MAX])
        .all(is_gone)
}

/// A handle sent through a channel belongs to who receives it; here that is
/// this program, under the number the kernel gives it on arrival. One
/// without the right to move stays.
fn moved_is_refused(own: &Own) -> bool {
    let stays = with(own.memory, rights::WRITE, |kept| {
        send(own.left, b"stays", Some(kept)) == Err(Error::AccessDenied)
    });
    let Ok(moved) = duplicate(own.memory, rights::WRITE | rights::TRANSFER) else {
        return false;
    };
    let sent = send(own.left, b"moved", Some(moved)) == Ok(5);
    let gone = close(moved) == Err(Error::BadHandle);
    let arrived = match receive(own.right, &mut [0; 8]) {
        Ok((5, Some(arrived))) => close(arrived) == Ok(0),
        _ => false,
    };
    stays && sent && gone && arrived
}

/// A message takes every handle it lists or, when one may not move, none.
fn messages_go_whole(own: &Own) -> bool {
    let copies = [(); MAX_MESSAGE_HANDLES]
        .map(|()| duplicate(own.memory, rights::WRITE | rights::TRANSFER).unwrap_or(NO_HANDLE));
    let Ok(kept) = duplicate(own.memory, rights::WRITE) else {
        return false;
    };
    let mut list = [NO_HANDLE; MAX_MESSAGE_HANDLES];
    let whole = send_handles(own.left, b"mixed", &[copies[0], kept]) == Err(Error::AccessDenied)
        && close(kept) == Ok(0)
        && send_handles(own.left, b"whole", &copies) == Ok(5)
        && receive_handles(own.right, &mut [0; 8], &mut list)
            .is_ok_and(|arrived| (arrived.len, arrived.handles) == (5, copies.len()));
    list.into_iter()
        .map(|handle| close(handle) == Ok(0))
        .fold(whole, |all, closed| all && closed)
}

fn closed_is_refused(own: &Own) -> bool {
    duplicate(own.memory, rights::WRITE).is_ok_and(|handle| {
        close(handle) == Ok(0) && is_gone(handle) && close(handle) == Err(Error::BadHandle)
    })
}

/// A copy of a handle that expires, asked to last forever, ends with it.
fn expired_is_refused(own: &Own) -> bool {
    let both = rights::WRITE | rights::DUPLICATE;
    let lend = |moment| {
        let brief = duplicate_until(own.memory, both, deadline(moment)).ok()?;
        let copy = duplicate(brief, rights::WRITE).ok()?;
        sleep(moment);
        Some([brief, copy].map(|handle| close(handle) == Err(Error::BadHandle)))
    };
    MOMENTS.into_iter().find_map(lend) == Some([true, true])
}

fn rights_never_widen(own: &Own) -> bool {
    let denied = Err(Error::AccessDenied);
    let reader = with(own.memory, rights::READ | rights::DUPLICATE, |handle| {
        fill(handle, 0, b"denied") == denied && duplicate(handle, rights::ALL) == denied
    });
    let writer = with(own.memory, rights::WRITE, |handle| {
        duplicate(handle, rights::WRITE) == denied
            && receive(handle, &mut [0; 8]) == Err(Error::AccessDenied)
            && Shared::map(handle).err() == Some(Error::AccessDenied)
    });
    reader && writer && duplicate(own.left, rights::WRITE) == denied
}

/// A channel end left with one protocol right cannot get another back, and
/// what it sends arrives with that right alone.
fn protocol_rights_arrive_narrowed(_: &Own) -> bool {
    const ONE: u64 = 1 << 32;
    let Ok((near, far)) = channel() else {
        return false;
    };
    let narrowed = narrow(near, rights::WRITE | ONE) == Ok(0)
        && narrow(near, rights::WRITE | rights::PROTOCOL) == Err(Error::AccessDenied)
        && send(near, b"narrow", None) == Ok(6)
        && receive_handles(far, &mut [0; 8], &mut [0; MAX_MESSAGE_HANDLES])
            == Ok(Arrived {
                len: 6,
                handles: 0,
                rights: ONE,
            });
    [near, far].into_iter().for_each(release);
    narrowed
}

/// A wait set reports a message that came, once, and forgets a handle when
/// it is closed, though another message came for it before.
fn waits_end_with_their_handle(_: &Own) -> bool {
    const KEY: u64 = 7;
    let (Ok(set), Ok((near, far))) = (WaitSet::new(), channel()) else {
        return false;
    };
    let mut events = Events::new();
    let mut reported = || {
        let came = set.collect(&mut events, 0)?;
        Ok(came.map(|event| (event.key, event.signals)).collect())
    };
    let once = set.register(far, KEY, READABLE).is_ok()
        && reported() == Err(Error::TimedOut)
        && send(near, b"one", None) == Ok(3)
        && reported() == Ok(Vec::from([(KEY, READABLE)]))
        && reported() == Err(Error::TimedOut)
        && send(near, b"two", None) == Ok(3);
    release(far);
    let forgotten = reported() == Err(Error::TimedOut);
    release(near);
    once && forgotten
}

/// A channel is no memory, and memory no channel.
fn kinds_never_mix(own: &Own) -> bool {
    fill(own.left, 0, b"mixed") == Err(Error::WrongObject)
        && send(own.memory, b"mixed", None) == Err(Error::WrongObject)
}

/// The channel takes its depth from one sender and no more, and takes one again once one is
/// received.
fn messages_stay_within_depth(own: &Own) -> bool {
    let take_all = || {
        (0..=CHANNEL_DEPTH)
            .take_while(|_| send(own.left, b"fill", None) == Ok(4))
            .count()
    };
    let filled =
        take_all() == CHANNEL_DEPTH && send(own.left, b"over", None) == Err(Error::WouldBlock);
    let room = receive(own.right, &mut [0; 8]) == Ok((4, None)) && take_all() == 1;
    while discard(own.right).is_ok() {}
    filled && room
}

/// A message with more handles than its receiver takes leaves them with the
/// sender, and one within the limit still arrives.
fn receivers_set_a_limit(own: &Own) -> bool {
    let Ok(sent) = duplicate(own.memory, rights::WRITE | rights::TRANSFER) else {
        return false;
    };
    let limit = |most| limit_handles(own.right, most);
    let refused = limit(0) == Ok(0)
        && send(own.left, b"over", Some(sent)) == Err(Error::AccessDenied)
        && send(own.left, b"plain", None) == Ok(5)
        && receive(own.right, &mut [0; 8]) == Ok((5, None))
        && close(sent) == Ok(0);
    refused && limit(MAX_MESSAGE_HANDLES) == Ok(0)
}

/// Memory is sealed only once nobody has it mapped to write; then it cannot
/// be written, and what was written before is there to read.
fn sealed_memory_stays_as_it_was(_: &Own) -> bool {
    let Ok((memory, first)) = Shared::create(1) else {
        return false;
    };
    let Ok(second) = Shared::map(memory) else {
        return false;
    };
    let kept = first.write_bytes(0, b"sealed") == 6
        && Sealed::map(memory).err() == Some(Error::AccessDenied)
        && first.seal(memory) == Err(Error::WouldBlock)
        && second.seal(memory) == Ok(0)
        && fill(memory, 0, b"broken") == Err(Error::AccessDenied)
        && Shared::map_lent(memory).err() == Some(Error::AccessDenied)
        && Sealed::map(memory).is_ok_and(|sealed| sealed.bytes().starts_with(b"sealed"));
    release(memory);
    kept
}

/// Copies of a handle end in [`Error::NoMemory`], and closing one makes room
/// for one, which gets another number.
fn handles_stay_within_a_limit(own: &Own) -> bool {
    let copy = || duplicate(own.memory, rights::WRITE);
    let full = Err(Error::NoMemory);
    let mut copies: Vec<u64> = (0..MOST_TRIED).map_while(|_| copy().ok()).collect();
    let held = copy() == full;
    let room = copies.pop().is_some_and(|last| {
        close(last) == Ok(0)
            && copy().is_ok_and(|next| {
                copies.push(next);
                next != last && copy() == full
            })
    });
    copies.into_iter().for_each(release);
    held && room
}
