use adkos_wire::{self as wire, status};
use alloc::format;

use super::*;
use crate::lending::tests::{ASKED, FIRST, SESSION, Shell, with_item};

/// The program's end of the first channel.
const GIVEN: u64 = FIRST + 1;
/// The shell's end of the channel to what is set aside, and the program's.
const ASIDE: (u64, u64) = (FIRST + 2, FIRST + 3);

/// The item of `shell`, with a channel that the program holds.
fn opened(shell: &Shell) -> LentItem<'static> {
    let mut item = LentItem::new("notes", SESSION);
    assert_eq!(item.open(&shell), Some(GIVEN));
    item
}

fn message(request: &Request<'_>, transaction: u32) -> Vec<u8> {
    let mut bytes = [0; MAX_MESSAGE];
    let encoded = request.encode(transaction, file::SINCE, &mut bytes, &mut [0]);
    Vec::from(&bytes[..encoded.unwrap().0])
}

/// What `told` makes of the answer to a `request` on `channel`, or its code.
fn ask<T>(
    (shell, item): (&Shell, &mut LentItem<'_>),
    channel: u64,
    request: &Request<'_>,
    told: impl FnOnce(&[u8], &[u64]) -> T,
) -> Result<T, u32> {
    item.serve(&shell, channel, &message(request, ASKED));
    let (header, body, handle) = shell.answer(Some(channel));
    if header.kind == Kind::Error {
        assert_eq!(handle, None);
        return Err(wire::decode(&body, &[], 0).unwrap());
    }
    Ok(told(&body, handle.as_slice()))
}

fn done(shell: &Shell, item: &mut LentItem<'_>, on: u64, request: &Request<'_>) -> Result<(), u32> {
    ask((shell, item), on, request, |_, _| ())
}

fn about(shell: &Shell, item: &mut LentItem<'_>, on: u64) -> (u64, u64) {
    let request = Request::About(file::AboutRequest::default());
    let told = ask((shell, item), on, &request, |body, _| {
        wire::decode::<file::AboutResponse>(body, &[], 0).unwrap()
    });
    let told = told.unwrap();
    assert_eq!(told.rights, Rights::READ.union(Rights::WRITE));
    (told.size, told.version)
}

fn read(shell: &Shell, item: &mut LentItem<'_>, on: u64, (offset, most): (u64, u32)) -> Vec<u8> {
    let read = file::ReadRequest::default().with_offset(offset);
    let request = Request::Read(read.with_most(most));
    let told = ask((shell, item), on, &request, |body, _| {
        let read: file::ReadResponse<'_> = wire::decode(body, &[], 0).unwrap();
        Vec::from(read.data.0)
    });
    told.unwrap()
}

fn write(
    shell: &Shell,
    item: &mut LentItem<'_>,
    on: u64,
    (offset, data): (Option<u64>, &[u8]),
) -> Result<u64, u32> {
    let write = file::WriteRequest::default().with_offset(offset);
    let request = Request::Write(write.with_data(Bytes(data)));
    ask((shell, item), on, &request, |body, _| {
        let written: file::WriteResponse = wire::decode(body, &[], 0).unwrap();
        written.offset
    })
}

fn resize(shell: &Shell, item: &mut LentItem<'_>, on: u64, size: u64) -> Result<(), u32> {
    let request = Request::Resize(file::ResizeRequest::default().with_size(size));
    done(shell, item, on, &request)
}

fn set_aside(shell: &Shell, item: &mut LentItem<'_>, on: u64) -> Result<u64, u32> {
    let request = Request::Aside(file::AsideRequest::default());
    ask((shell, item), on, &request, |body, handles| {
        let made: file::AsideResponse = wire::decode(body, handles, 0).unwrap();
        made.file.raw()
    })
}

fn place(shell: &Shell, item: &mut LentItem<'_>, on: u64) -> Result<(), u32> {
    done(
        shell,
        item,
        on,
        &Request::Place(file::PlaceRequest::default()),
    )
}

const fn code(failure: Failure) -> Result<(), u32> {
    Err(failure.value())
}

#[test]
fn an_item_is_read_from_any_offset() {
    let shell = with_item(b"words");
    let item = &mut opened(&shell);
    assert_eq!(about(&shell, item, FIRST), (5, 0));
    for (asked, expected) in [
        ((0, u32::MAX), &b"words"[..]),
        ((0, 5), b"words"),
        ((0, 2), b"wo"),
        ((3, 9), b"ds"),
        ((5, 1), b""),
        ((0, 0), b""),
        ((u64::MAX, u32::MAX), b""),
    ] {
        assert_eq!(read(&shell, item, FIRST, asked), expected, "{asked:?}");
    }
}

#[test]
fn an_item_is_written_anywhere_in_it_and_at_its_end() {
    for (offset, data, at, expected) in [
        (Some(0), &b"WO"[..], 0, &b"WOrds"[..]),
        (Some(4), b"dy", 4, b"worddy"),
        (Some(5), b"!", 5, b"words!"),
        (None, b"!", 5, b"words!"),
        (None, b"", 5, b"words"),
    ] {
        let shell = with_item(b"words");
        let item = &mut opened(&shell);
        assert_eq!(write(&shell, item, FIRST, (offset, data)), Ok(at));
        assert_eq!(*shell.item.borrow(), expected);
        assert_eq!(shell.writes.get(), 1);
    }
}

#[test]
fn an_item_is_cut() {
    let shell = with_item(b"words");
    let item = &mut opened(&shell);
    for (size, expected) in [(5, &b"words"[..]), (2, b"wo"), (0, b"")] {
        assert_eq!(resize(&shell, item, FIRST, size), Ok(()));
        assert_eq!(*shell.item.borrow(), expected);
    }
}

#[test]
fn an_item_takes_max_item_bytes_and_no_more() {
    let too_large = Failure::TooLarge.value();
    let shell = with_item(&[b'a'; MAX_ITEM - 1]);
    let item = &mut opened(&shell);
    assert_eq!(write(&shell, item, FIRST, (None, b"b")), Ok(255));
    for offset in [None, Some(MAX_ITEM as u64), Some(u64::MAX)] {
        let written = write(&shell, item, FIRST, (offset, b"c"));
        assert_eq!(written, Err(too_large), "{offset:?}");
    }
    for size in [MAX_ITEM as u64 + 1, u64::MAX] {
        assert_eq!(resize(&shell, item, FIRST, size), Err(too_large));
    }
    assert_eq!(resize(&shell, item, FIRST, MAX_ITEM as u64), Ok(()));
    assert_eq!(shell.item.borrow().len(), MAX_ITEM);
}

#[test]
fn an_item_takes_only_text() {
    let shell = with_item(b"words");
    let item = &mut opened(&shell);
    let bad = Err(Failure::BadValue.value());
    for written in [
        (None, &b"\xff"[..]),
        (Some(1), b"\0"),
        (Some(6), b"past the end"),
    ] {
        assert_eq!(write(&shell, item, FIRST, written), bad);
    }
    assert_eq!(resize(&shell, item, FIRST, 6), code(Failure::BadValue));
    assert_eq!(*shell.item.borrow(), b"words");
}

#[test]
fn what_is_set_aside_takes_the_place_of_the_item_whole() {
    let shell = with_item(b"words");
    let item = &mut opened(&shell);
    assert_eq!(set_aside(&shell, item, FIRST), Ok(ASIDE.1));
    let channels: Vec<u64> = item.channels().collect();
    assert_eq!(channels, [ASIDE.0, FIRST]);
    assert_eq!(about(&shell, item, ASIDE.0), (0, 0));
    let letters = "né".as_bytes();
    for byte in letters {
        write(&shell, item, ASIDE.0, (None, &[*byte])).unwrap();
    }
    assert_eq!(read(&shell, item, ASIDE.0, (0, 9)), letters);
    assert_eq!(read(&shell, item, FIRST, (0, 9)), b"words");
    assert_eq!(*shell.item.borrow(), b"words");

    assert_eq!(place(&shell, item, ASIDE.0), Ok(()));
    assert_eq!(*shell.item.borrow(), letters);
    assert_eq!(about(&shell, item, FIRST), (3, 1));
    write(&shell, item, ASIDE.0, (None, b"!")).unwrap();
    assert_eq!(read(&shell, item, FIRST, (0, 9)), "né!".as_bytes());
}

#[test]
fn only_what_is_set_aside_is_placed_and_only_if_it_is_text() {
    let shell = with_item(b"words");
    let item = &mut opened(&shell);
    assert_eq!(place(&shell, item, FIRST), code(Failure::Refused));
    set_aside(&shell, item, FIRST).unwrap();
    let again = set_aside(&shell, item, ASIDE.0);
    assert_eq!(again, Err(Failure::Refused.value()));
    write(&shell, item, ASIDE.0, (None, b"\xff")).unwrap();
    assert_eq!(place(&shell, item, ASIDE.0), code(Failure::BadValue));
    assert_eq!(*shell.item.borrow(), b"words");
    assert_eq!(about(&shell, item, FIRST), (5, 0));
}

#[test]
fn a_program_holds_max_ends_channels_to_an_item() {
    let shell = with_item(b"words");
    let item = &mut opened(&shell);
    for _ in 1..MAX_ENDS {
        set_aside(&shell, item, FIRST).unwrap();
    }
    let full = Err(Failure::Full.value());
    let past = if cfg!(miri) { 1 } else { 10 };
    for _ in 0..past * MAX_ENDS {
        assert_eq!(set_aside(&shell, item, FIRST), full);
    }
    let absurd = if cfg!(miri) { 100 } else { 1_000_000 };
    for _ in 0..absurd {
        let lent = item.lend(&&shell, For::Aside(copied(b"")));
        assert_eq!(lent, Err(Failure::Full));
    }
    assert_eq!(shell.made.get(), MAX_ENDS as u64);
    item.close(&&shell, ASIDE.0);
    assert_eq!(*shell.released.borrow(), [ASIDE.0]);
    assert!(set_aside(&shell, item, FIRST).is_ok());
    item.close(&&shell, FIRST + 4);
    shell.full.set(true);
    assert_eq!(set_aside(&shell, item, FIRST), full);
}

#[test]
fn a_channel_that_does_not_reach_the_program_is_closed() {
    let shell = with_item(b"words");
    let item = &mut opened(&shell);
    let request = Request::Aside(file::AsideRequest::default());
    item.serve(&&shell, FIRST, &message(&request, 0));
    assert!(shell.sent.borrow().is_empty());
    assert_eq!(*shell.released.borrow(), [ASIDE.1]);
}

#[test]
fn the_account_says_why_an_item_is_not_there() {
    let shell = with_item(b"words");
    let item = &mut opened(&shell);
    let all = [
        (accounts::Failure::NotFound, Failure::Gone),
        (accounts::Failure::Locked, Failure::Refused),
        (accounts::Failure::StorageFull, Failure::NoRoom),
        (accounts::Failure::OnlyRead, Failure::ReadOnly),
        (accounts::Failure::Tampered, Failure::Failed),
    ];
    let checked = if cfg!(miri) { &all[..2] } else { &all };
    for &(why, told) in checked {
        let told = told.value();
        shell.fails.set(Some(why));
        assert_eq!(write(&shell, item, FIRST, (None, b"!")), Err(told));
        shell.fails.set(None);
        shell.hides.set(Some(why));
        assert_eq!(write(&shell, item, FIRST, (None, b"!")), Err(told));
        let about = Request::About(file::AboutRequest::default());
        assert_eq!(done(&shell, item, FIRST, &about), Err(told));
        let read = Request::Read(file::ReadRequest::default());
        assert_eq!(done(&shell, item, FIRST, &read), Err(told));
        shell.hides.set(None);
    }
    assert_eq!(*shell.item.borrow(), b"words");
}

#[test]
fn what_an_item_does_not_serve_is_told_as_unknown() {
    let shell = with_item(b"words");
    let item = &mut opened(&shell);
    let sync = Request::Sync(file::SyncRequest::default());
    assert_eq!(done(&shell, item, FIRST, &sync), Ok(()));
    let unknown = Err(status::UNKNOWN_METHOD);
    for request in [
        Request::Date(file::DateRequest::default()),
        Request::TakeBack(file::TakeBackRequest::default()),
        Request::Lend(file::LendRequest::default()),
        Request::Stream(file::StreamRequest::default()),
    ] {
        assert_eq!(done(&shell, item, FIRST, &request), unknown, "{request:?}");
    }
}

#[test]
fn what_is_no_request_on_a_channel_of_the_item_gets_no_answer() {
    let shell = with_item(b"words");
    let item = &mut opened(&shell);
    let cut = Request::Resize(file::ResizeRequest::default());
    let asked = message(&cut, ASKED);
    let (header, body) = Header::decode(&asked).unwrap();
    let other = Header {
        protocol: accounts::PROTOCOL,
        ..header
    };
    let response = Header {
        kind: Kind::Response,
        ..header
    };
    for header in [other, response] {
        let message = [&header.encode()[..], body].concat();
        item.serve(&&shell, FIRST, &message);
    }
    item.serve(&&shell, FIRST, &[0; 3]);
    item.serve(&&shell, ASIDE.0, &asked);
    assert!(shell.sent.borrow().is_empty());
    assert_eq!(*shell.item.borrow(), b"words");
    item.serve(&&shell, FIRST, &message(&cut, 0));
    assert!(shell.sent.borrow().is_empty());
    assert!(shell.item.borrow().is_empty());
}

#[test]
fn a_program_that_replaces_its_item_again_and_again_always_finds_room() {
    let shell = with_item(b"words");
    let item = &mut opened(&shell);
    let mut closed = None;
    let rounds = if cfg!(miri) { 4 } else { 10 };
    for round in 0..rounds {
        let first = item.channels().next();
        if let Some(closed) = closed.take() {
            assert_eq!(
                first,
                Some(closed),
                "its room is back before it is asked for"
            );
            item.close(&&shell, closed);
        }
        set_aside(&shell, item, FIRST).unwrap();
        let aside = item.channels().next().unwrap();
        write(&shell, item, aside, (None, format!("{round}").as_bytes())).unwrap();
        place(&shell, item, aside).unwrap();
        closed = Some(aside);
    }
    assert_eq!(*shell.item.borrow(), format!("{}", rounds - 1).as_bytes());
}

#[test]
fn after_a_place_that_failed_the_channel_is_for_nothing() {
    let shell = with_item(b"words");
    let item = &mut opened(&shell);
    set_aside(&shell, item, FIRST).unwrap();
    for (why, told) in [
        (accounts::Failure::StorageFull, Failure::NoRoom),
        (accounts::Failure::StorageDevice, Failure::Failed),
        (accounts::Failure::StorageDevice, Failure::Refused),
    ] {
        shell.fails.set(Some(why));
        assert_eq!(place(&shell, item, ASIDE.0), code(told));
    }
    shell.fails.set(None);
    let gone = Err(Failure::Gone.value());
    assert_eq!(write(&shell, item, ASIDE.0, (None, b"!")), gone);
    assert_eq!(resize(&shell, item, ASIDE.0, 0), code(Failure::Gone));
    assert_eq!(
        set_aside(&shell, item, ASIDE.0),
        Err(Failure::Refused.value())
    );
    assert_eq!(about(&shell, item, FIRST), (5, 1));
}

#[test]
fn the_bytes_of_an_item_never_move_when_they_grow() {
    let mut item = copied(b"a");
    let at = item.expose().as_ptr();
    put(item.expose_mut(), None, &[b'b'; MAX_ITEM - 1]).unwrap();
    assert_eq!(
        (item.expose().len(), item.expose().as_ptr()),
        (MAX_ITEM, at)
    );
}

#[test]
fn what_an_item_holds_is_never_shown() {
    let shell = with_item(b"words");
    let item = &mut opened(&shell);
    set_aside(&shell, item, FIRST).unwrap();
    write(&shell, item, ASIDE.0, (None, b"secret")).unwrap();
    let shown = format!("{:?}", item.ends);
    assert_eq!(shown, "[End { channel: 80, .. }, End { channel: 82, .. }]");
}
