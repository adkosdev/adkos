use super::*;

#[test]
fn a_card_this_client_cannot_use_is_refused() {
    let maker = [2, 0, 0, 0, 0, 1];
    let card = Description::default()
        .with_maker(Bytes(&maker))
        .with_most(MOST)
        .with_step(64)
        .with_align(64)
        .with_senders(1)
        .with_receivers(1)
        .with_depth(32);
    assert_eq!(usable(&card), Some(maker));
    assert_eq!(usable(&card.with_step(2048).with_align(1)), Some(maker));
    for refused in [
        Description::default(),
        card.with_maker(Bytes(&maker[..5])),
        card.with_most(MOST - 1),
        card.with_step(0),
        card.with_step(4096),
        card.with_align(0),
        card.with_align(3),
        card.with_senders(0),
        card.with_receivers(0),
        card.with_depth(31),
    ] {
        assert_eq!(usable(&refused), None, "{refused:?}");
    }
}

#[test]
fn only_a_link_that_goes_down_opens_all_again() {
    let (mut bytes, mut handles) = ([0; 256], [0; 1]);
    for up in [false, true] {
        let link = network::Link::default().with_up(up);
        let event = Event::Changed(network::ChangedEvent::default().with_link(link));
        let (len, _) = event
            .encode(network::SINCE, &mut bytes, &mut handles)
            .unwrap();
        let (header, body) = Header::decode(&bytes[..len]).unwrap();
        assert_eq!(went_down(&header, body), !up);
        assert!(!went_down(&header, &[]));
    }
}

#[test]
fn a_closed_queue_is_a_driver_that_starts_again() {
    assert_eq!(without_queue(Error::PeerClosed), State::Down);
    for error in [Error::BadHandle, Error::AccessDenied] {
        assert_eq!(without_queue(error), State::Gone(error));
    }
}

#[test]
fn a_call_never_has_the_number_of_one_without_answer() {
    let mut call = u32::MAX - 1;
    assert_eq!((next(&mut call), next(&mut call)), (u32::MAX, 1));
}
