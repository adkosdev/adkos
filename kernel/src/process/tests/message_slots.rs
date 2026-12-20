//! Message slots: a message travels in a slot of its sender's, which goes
//! back to the sender, wiped, when it is received. `tests/round_trips.rs`
//! shows that round trips then take nothing from the heap.

use super::*;

/// `B` receives one message on its end of the channel `connected` made.
fn receive(system: &mut System, user: &mut User) -> u64 {
    call(system, user, B, call::RECEIVE, [0, 0x3000, 16, 0x4000])
}

#[test]
fn a_received_message_leaves_its_sender_a_wiped_slot() {
    let (mut system, mut user) = connected();
    assert_eq!(send_byte(&mut system, &mut user, 1), 1);
    assert!(system.processes[A].spare.is_empty());
    assert_eq!(receive(&mut system, &mut user), 1);
    let spare = &system.processes[A].spare;
    let slot = spare.front().expect("the slot went back to its sender");
    assert_eq!(spare.len(), 1);
    assert!(slot.bytes.is_empty() && slot.bytes.capacity() >= MAX_MESSAGE);
    assert_eq!((slot.handle, slot.sender), (None, None));
    assert_eq!(system.processes[A].messages, QUOTA.messages);
}

#[test]
fn a_failed_send_keeps_its_slot_and_charges_nothing() {
    let (mut system, mut user) = connected();
    assert_eq!(send_byte(&mut system, &mut user, 1), 1);
    assert_eq!(receive(&mut system, &mut user), 1);
    user.unreadable_from = Some(0x2000);
    assert_eq!(
        send_byte(&mut system, &mut user, 1),
        Error::BadAddress.code()
    );
    assert_eq!(system.processes[A].spare.len(), 1);
    assert_eq!(system.processes[A].messages, QUOTA.messages);
}

#[test]
fn spare_slots_never_outnumber_the_messages_left_to_send() {
    let (mut system, mut user) = connected();
    for _ in 0..CHANNEL_DEPTH {
        assert_eq!(send_byte(&mut system, &mut user, 1), 1);
    }
    for _ in 0..CHANNEL_DEPTH {
        assert_eq!(receive(&mut system, &mut user), 1);
    }
    assert_eq!(system.processes[A].spare.len(), CHANNEL_DEPTH);
    let process = system.processes.get_mut(A).unwrap();
    process.lend_messages(QUOTA.messages - 2);
    assert_eq!(process.spare.len(), 2);
    for _ in 0..2 {
        assert_eq!(send_byte(&mut system, &mut user, 1), 1);
    }
    assert_eq!(
        send_byte(&mut system, &mut user, 1),
        Error::WouldBlock.code()
    );
    for _ in 0..2 {
        assert_eq!(receive(&mut system, &mut user), 1);
    }
    assert_eq!(system.processes[A].spare.len(), 2);
}
