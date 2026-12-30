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
    let other = connect_again(&mut system);
    for handle in [1, other] {
        assert_eq!(send_byte(&mut system, &mut user, handle), 1);
    }
    assert_eq!(
        send_byte(&mut system, &mut user, 1),
        Error::WouldBlock.code()
    );
    assert_eq!(receive(&mut system, &mut user), 1);
    assert_eq!(system.processes[A].spare.len(), 1);
}

#[test]
fn a_reused_slot_shows_nothing_of_a_longer_message_before_it() {
    let (mut system, mut user) = connected();
    user.memory.insert(0x2000, vec![b's'; 64]);
    let long = call(
        &mut system,
        &mut user,
        A,
        call::SEND,
        [1, 0x2000, 64, NO_HANDLE],
    );
    assert_eq!(long, 64);
    let received = call(
        &mut system,
        &mut user,
        B,
        call::RECEIVE,
        [0, 0x3000, 64, 0x4000],
    );
    assert_eq!(received, 64);
    user.memory.insert(0x2000, vec![b'p'; 4]);
    assert_eq!(
        call(
            &mut system,
            &mut user,
            A,
            call::SEND,
            [1, 0x2000, 4, NO_HANDLE]
        ),
        4
    );
    assert_eq!(
        call(
            &mut system,
            &mut user,
            B,
            call::RECEIVE,
            [0, 0x3000, 64, 0x4000]
        ),
        4
    );
    assert_eq!(user.memory[&0x3000], b"pppp");
}

#[test]
fn a_slot_that_carried_a_handle_comes_back_without_it() {
    let (mut system, mut user) = connected();
    let lent = call(
        &mut system,
        &mut user,
        A,
        call::DUPLICATE,
        [0, 9, FOREVER, 0],
    );
    assert_eq!(
        call(&mut system, &mut user, A, call::SEND, [1, 0x2000, 4, lent]),
        4
    );
    assert_eq!(receive(&mut system, &mut user), 4);
    let slot = system.processes[A]
        .spare
        .front()
        .expect("the slot came back");
    assert_eq!(slot.handle, None);
}

#[test]
fn a_sender_keeps_no_slot_past_the_messages_it_may_send() {
    let (mut system, _) = connected();
    let owner = (A, system.processes[A].serial);
    let slots = || Inbox::from_iter([Message::slot(), Message::slot()]);
    system
        .processes
        .get_mut(A)
        .unwrap()
        .lend_messages(QUOTA.messages);
    system.keep(owner, slots());
    assert!(system.processes[A].spare.is_empty());
    system.processes.get_mut(A).unwrap().messages = 1;
    system.keep(owner, slots());
    assert_eq!(system.processes[A].spare.len(), 1);
}
