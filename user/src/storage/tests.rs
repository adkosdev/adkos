use alloc::collections::BTreeMap;
use alloc::string::ToString;
use alloc::vec;
use core::cell::{Cell, RefCell};

use adkos_wire::{Header, Kind, Text};

use super::*;
use crate::account::MAX_PAGES;
use crate::account_desk::Files as _;
use crate::volume_desk::Storage as _;

/// How much of a file an answer of [`Service`] takes.
const PIECE: usize = 1000;
const HANDLE: u64 = 9;
const HEADER: Header = Header {
    kind: Kind::Request,
    protocol: 1,
    method: 2,
    transaction: 3,
};
/// The names on a page of a directory.
const PAGE: usize = 2;

/// A files service in memory, where a directory is a name with no data.
#[derive(Default)]
struct Service {
    kept: RefCell<BTreeMap<String, Option<Vec<u8>>>>,
    /// Why it refuses every call.
    fault: Cell<Option<Fault>>,
    /// The directory it listed last, and how many pages in all.
    listed: RefCell<String>,
    pages: Cell<u32>,
    /// What it was last given: a message or both headers.
    given: RefCell<Vec<u8>>,
    released: Cell<u64>,
    /// It lists pages for ever, with a name on each or none.
    endless: Option<bool>,
}

impl Service {
    fn works(&self) -> Result<(), Fault> {
        self.fault.get().map_or(Ok(()), Err)
    }

    fn holds(&self, path: &str) -> bool {
        self.kept.borrow().contains_key(path)
    }
}

impl super::Service for Service {
    fn get(&self, path: &str, offset: u64, into: &mut Vec<u8>) -> Result<usize, Fault> {
        self.works()?;
        let kept = self.kept.borrow();
        let data = kept.get(path).ok_or(Fault::Failed(Refusal::NotFound))?;
        let rest = &data.as_ref().unwrap()[usize::try_from(offset).unwrap()..];
        let piece = &rest[..rest.len().min(PIECE)];
        into.extend(piece);
        Ok(piece.len())
    }

    fn set(&self, path: &str, data: &[u8]) -> Result<(), Fault> {
        self.works()?;
        let data = Some(data.to_vec());
        self.kept.borrow_mut().insert(path.to_string(), data);
        Ok(())
    }

    fn new_directory(&self, path: &str) -> Result<(), Fault> {
        self.works()?;
        if self.holds(path) {
            return Err(Fault::Failed(Refusal::Exists));
        }
        self.kept.borrow_mut().insert(path.to_string(), None);
        Ok(())
    }

    fn remove(&self, path: &str) -> Result<(), Fault> {
        self.works()?;
        let removed = self.kept.borrow_mut().remove(path);
        removed.map(drop).ok_or(Fault::Failed(Refusal::NotFound))
    }

    fn list(&self, path: &str, each: &mut dyn FnMut(&Entry<'_>)) -> Result<bool, Fault> {
        self.works()?;
        self.listed.replace(path.to_string());
        self.pages.set(self.pages.get().checked_add(1).unwrap());
        if let Some(named) = self.endless {
            if named {
                each(&Entry::default().with_name(Text("again")));
            }
            return Ok(true);
        }
        if !self.holds(path) {
            return Err(Fault::Failed(Refusal::NotFound));
        }
        let kept = self.kept.borrow();
        let inside =
            |name: &'_ String| name.strip_prefix(path)?.strip_prefix('/').map(String::from);
        let names: Vec<_> = kept.keys().filter_map(inside).collect();
        for name in names.iter().take(PAGE) {
            each(&Entry::default().with_name(Text(name)));
        }
        Ok(names.len() > PAGE)
    }

    fn wait<'b>(&self, buffer: &'b mut [u8; MAX_MESSAGE]) -> Result<Message<'b>, Error> {
        self.works().map_err(|_| Error::PeerClosed)?;
        Ok((HEADER, &buffer[..1], Some(HANDLE)))
    }

    fn lend(&self, [first, second]: [&[u8]; 2]) -> Option<u64> {
        self.given.replace([first, second].concat());
        Some(HANDLE)
    }

    fn take(&self, memory: u64, [first, second]: [u32; 2]) -> Option<[Vec<u8>; 2]> {
        assert_eq!(memory, HANDLE);
        Some([first, second].map(|len| vec![1; usize::try_from(len).unwrap()]))
    }
}

impl Client for Service {
    fn answer(&self, message: &[u8], handle: Option<u64>) -> Result<(), Error> {
        self.works().map_err(|_| Error::PeerClosed)?;
        assert_eq!(handle, Some(HANDLE));
        self.given.replace(message.to_vec());
        Ok(())
    }

    fn release(&self, handle: u64) {
        self.released.set(handle);
    }
}

fn storage() -> Storage<Service> {
    Storage(Service::default())
}

fn failing(fault: Fault) -> Storage<Service> {
    let storage = storage();
    storage.0.fault.set(Some(fault));
    storage
}

#[test]
fn a_file_reads_as_it_was_written_whatever_its_length() {
    let storage = storage();
    for len in [0, 1, PIECE, 3 * PIECE + 1, LARGEST] {
        let data: Vec<u8> = (0..=u8::MAX).cycle().take(len).collect();
        storage.write("/file", &data).unwrap();
        assert_eq!(storage.read("/file"), Ok(data), "{len}");
    }
    assert_eq!(storage.read("/other"), Err("not found"));
}

#[test]
fn a_file_past_the_largest_is_not_read() {
    let storage = storage();
    for len in [LARGEST + PIECE, 10 * LARGEST, 1 << 24] {
        storage.write("/file", &vec![7; len]).unwrap();
        assert_eq!(storage.read("/file"), Err("too large"), "{len}");
    }
}

#[test]
fn a_directory_is_made_and_a_file_removed_once_or_twice() {
    let storage = storage();
    for _ in 0..2 {
        assert_eq!(storage.directory("/users"), Ok(()));
        assert!(storage.0.holds("/users"));
    }
    storage.write("/file", b"data").unwrap();
    for _ in 0..2 {
        assert_eq!(Homes::remove(&storage, "/file"), Ok(()));
        assert!(!storage.0.holds("/file"));
    }
    storage.write("/file", b"data").unwrap();
    assert_eq!(storage.erase("/file"), Ok(()));
    assert_eq!(storage.erase("/file"), Err("not found"));
}

#[test]
fn emptying_a_directory_removes_what_every_page_lists() {
    let storage = storage();
    assert_eq!(storage.empty("/ana"), Ok(()));
    storage.directory("/ana").unwrap();
    for name in ["/ana/1", "/ana/2", "/ana/3", "/ana/4", "/ana/5", "/anabel"] {
        storage.write(name, b"data").unwrap();
    }
    assert_eq!(storage.empty("/ana"), Ok(()));
    let kept = storage.0.kept.borrow();
    assert!(kept.keys().eq(["/ana", "/anabel"]));
}

#[test]
fn a_listing_that_never_ends_is_left() {
    for (named, pages) in [(false, 1), (true, MAX_PAGES)] {
        let storage = Storage(Service {
            endless: Some(named),
            ..Service::default()
        });
        assert_eq!(storage.empty("/ana"), Err("storage"));
        assert_eq!(storage.0.pages.get(), pages);
    }
}

#[test]
fn each_fault_has_its_reason_in_every_call() {
    for (fault, reason) in [
        (Fault::Failed(Refusal::Device), "storage device"),
        (Fault::Failed(Refusal::Corrupt), "storage corrupt"),
        (Fault::Failed(Refusal::Full), "storage full"),
        (Fault::Failed(Refusal::TooLarge), "storage full"),
        (Fault::Failed(Refusal::BadName), "storage"),
        (Fault::Status(1), "storage"),
        (Fault::Channel(Error::PeerClosed), "no storage"),
    ] {
        let storage = failing(fault);
        assert_eq!(storage.read("/file"), Err(reason));
        assert_eq!(storage.write("/file", b"data"), Err(reason));
        assert_eq!(storage.directory("/ana"), Err(reason));
        assert_eq!(Homes::remove(&storage, "/file"), Err(reason));
        assert_eq!(storage.erase("/file"), Err(reason));
        assert_eq!(storage.empty("/ana"), Err(reason));
    }
}

#[test]
fn it_serves_the_volume_unless_its_channel_failed() {
    let storage = storage();
    assert_eq!(storage.serving(), Ok(()));
    assert_eq!(*storage.0.listed.borrow(), "/");
    let corrupt = failing(Fault::Failed(Refusal::Corrupt));
    assert_eq!(corrupt.serving(), Ok(()));
    let gone = failing(Fault::Channel(Error::PeerClosed));
    assert_eq!(gone.serving(), Err("no storage"));
}

#[test]
fn the_messages_and_the_headers_go_through_whole() {
    let storage = storage();
    let mut buffer = [7; MAX_MESSAGE];
    let message = storage.wait(&mut buffer);
    assert_eq!(message, Ok((HEADER, &[7][..], Some(HANDLE))));
    assert_eq!(storage.answer(b"key", Some(HANDLE)), Ok(()));
    assert_eq!(*storage.0.given.borrow(), b"key");
    assert_eq!(storage.lend([b"one", b"two"]), Some(HANDLE));
    assert_eq!(*storage.0.given.borrow(), b"onetwo");
    assert_eq!(storage.take(HANDLE, [1, 2]), Some([vec![1], vec![1, 1]]));
    Client::release(&storage, HANDLE);
    assert_eq!(storage.0.released.get(), HANDLE);

    let gone = failing(Fault::Channel(Error::PeerClosed));
    assert_eq!(gone.wait(&mut buffer), Err("no storage"));
    assert_eq!(gone.answer(b"key", Some(HANDLE)), Err(Error::PeerClosed));
}
