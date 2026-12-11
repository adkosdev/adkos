use super::{Error, Kernel, OnExit};

/// A sender ends with a message still queued; another process starts and
/// fills its own slots. The receiver must still read what was sent.
fn after_a_dead_sender(on_exit: OnExit) -> (Option<u64>, bool) {
    let mut kernel = Kernel::new(16, on_exit);
    let (sender, receiver) = (kernel.spawn(4), kernel.spawn(4));
    let chan = kernel.channel(receiver);
    kernel.send(sender, chan, 42).unwrap();
    kernel.exit(sender);
    let newcomer = kernel.spawn(8);
    kernel.scribble(newcomer, 666);
    let accounted = kernel.accounted();
    (kernel.receive(chan), accounted)
}

#[test]
fn freeing_a_dead_senders_pool_at_once_hands_its_queued_slots_to_another_process() {
    let (read, accounted) = after_a_dead_sender(OnExit::FreePool);
    assert_eq!(read, Some(666), "the receiver reads the newcomer's bytes");
    assert!(!accounted, "a queued slot is also in the newcomer's pool");
}

#[test]
fn a_dead_senders_pool_lives_until_its_messages_are_received() {
    assert_eq!(after_a_dead_sender(OnExit::KeepPool), (Some(42), true));
}

/// A server sends events to its clients from its own slots. One program
/// that opens `hostile` connections and never reads them holds `cap` of the
/// server's slots each.
fn honest_event_after(hostile: usize, cap: usize, server_slots: usize) -> Result<(), Error> {
    let mut kernel = Kernel::new(cap, OnExit::KeepPool);
    let server = kernel.spawn(server_slots);
    let attacker = kernel.spawn(4);
    let honest = kernel.spawn(4);
    let silent: Vec<_> = (0..hostile).map(|_| kernel.channel(attacker)).collect();
    let listening = kernel.channel(honest);
    for &chan in &silent {
        while kernel.send(server, chan, 1).is_ok() {}
    }
    kernel.send(server, listening, 2)
}

/// The boot services get 256 messages; an app may hold 1024 handles. With
/// events sent as messages, one program starves a server's events to every
/// other client with 256 / cap silent connections, whatever the cap.
#[test]
fn events_sent_as_messages_let_one_silent_program_starve_the_others() {
    for (cap, enough) in [(1, 256), (4, 64), (16, 16), (64, 4)] {
        assert!(honest_event_after(enough - 1, cap, 256).is_ok());
        assert_eq!(honest_event_after(enough, cap, 256), Err(Error::WouldBlock));
    }
}

/// Events raised as notification bits take no slot: 1024 silent connections
/// change nothing for the honest client.
#[test]
fn events_raised_as_bits_reach_every_client() {
    let mut kernel = Kernel::new(16, OnExit::KeepPool);
    let attacker = kernel.spawn(4);
    let honest = kernel.spawn(4);
    let silent: Vec<_> = (0..1024).map(|_| kernel.channel(attacker)).collect();
    let listening = kernel.channel(honest);
    for &chan in &silent {
        for bit in 0..64 {
            kernel.notify(chan, 1 << bit).unwrap();
        }
    }
    kernel.notify(listening, 0b10).unwrap();
    assert_eq!(kernel.take_events(listening), 0b10);
}

#[test]
fn slots_add_up_through_sends_receives_and_exits() {
    let mut kernel = Kernel::new(3, OnExit::KeepPool);
    let pids: Vec<_> = (0..4).map(|_| kernel.spawn(5)).collect();
    let chans: Vec<_> = pids.iter().map(|&pid| kernel.channel(pid)).collect();
    let mut seed = 7u64;
    for step in 0..5000 {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let pick = (seed >> 33) as usize;
        match pick % 7 {
            0..=3 => {
                let _ = kernel.send(pids[pick % 4], chans[(pick >> 3) % 4], step);
            }
            4 | 5 => {
                let _ = kernel.receive(chans[(pick >> 3) % 4]);
            }
            _ if step % 997 == 0 => kernel.exit(pids[(pick >> 3) % 4]),
            _ => {}
        }
        assert!(kernel.accounted(), "slots stop adding up at step {step}");
    }
}
