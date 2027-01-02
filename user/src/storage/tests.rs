use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec;
use core::cell::{Cell, RefCell};

use adkos_wire::{Handle, Header, Kind};

use super::*;
use crate::account_desk::Files as _;
use crate::volume_desk::Storage as _;

const HANDLE: u64 = 9;
const NONE: Refusal = Refusal::Directory(directory::Failure::NotFound);
const NO_ROOM: Refusal = Refusal::File(open_file::Failure::NoRoom);
const HEADER: Header = Header {
    kind: Kind::Request,
    protocol: 1,
    method: 2,
    transaction: 3,
};

/// A files service in memory, where a directory is a name with no data.
#[derive(Default)]
struct Service {
    kept: RefCell<BTreeMap<String, Option<Vec<u8>>>>,
    /// Why it refuses every call.
    fault: Cell<Option<Fault>>,
    /// Whether there is no room for new bytes.
    is_full: Cell<bool>,
    /// What it was last given: a message or both headers.
    given: RefCell<Vec<u8>>,
    released: Cell<u64>,
    /// How many more entries every directory has than it lists.
    more: Cell<usize>,
    /// The copy of the header it was told to replace first.
    place: Cell<Option<u8>>,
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
    fn read(&self, path: &str, most: usize) -> Result<Option<Vec<u8>>, Fault> {
        self.works()?;
        let kept = self.kept.borrow();
        let data = kept.get(path).ok_or(Fault::Failed(NONE))?;
        let data = data.as_ref().unwrap();
        Ok((data.len() <= most).then(|| data.clone()))
    }

    fn put(&self, path: &str, data: &[u8]) -> Result<(), Fault> {
        self.works()?;
        if self.is_full.get() {
            return Err(Fault::Failed(NO_ROOM));
        }
        let data = Some(data.to_vec());
        self.kept.borrow_mut().insert(path.to_string(), data);
        Ok(())
    }

    fn write_over(&self, path: &str, data: &[u8]) -> Result<(), Fault> {
        self.works()?;
        assert!(self.is_full.get(), "it is only for a full volume");
        let mut kept = self.kept.borrow_mut();
        let over = kept.get_mut(path).ok_or(Fault::Failed(NONE))?;
        let over = over.as_mut().unwrap();
        if over.len() != data.len() {
            return Err(Fault::Failed(NO_ROOM));
        }
        over.copy_from_slice(data);
        Ok(())
    }

    fn new_directory(&self, path: &str) -> Result<(), Fault> {
        self.works()?;
        if self.holds(path) {
            return Err(Fault::Failed(Refusal::Directory(
                directory::Failure::Exists,
            )));
        }
        self.kept.borrow_mut().insert(path.to_string(), None);
        Ok(())
    }

    fn directories(&self, path: &str, most: usize) -> Result<Vec<String>, Fault> {
        self.works()?;
        let kept = self.kept.borrow();
        let below = kept.iter().filter(|(_, held)| held.is_none());
        let inside = below.filter_map(|(at, _)| at.strip_prefix(path)?.strip_prefix('/'));
        let names: Vec<_> = inside.map(ToString::to_string).collect();
        if names.is_empty() {
            return Err(Fault::Failed(NONE));
        }
        if names.len().saturating_add(self.more.get()) > most {
            return Err(Fault::Channel(Error::NoMemory));
        }
        Ok(names)
    }

    fn remove(&self, path: &str) -> Result<(), Fault> {
        self.works()?;
        let removed = self.kept.borrow_mut().remove(path);
        removed.map(drop).ok_or(Fault::Failed(NONE))
    }

    fn ask<'b, T: Wire<'b>>(
        &self,
        request: &sealed::Request<'_>,
        (buffer, slot): (&'b mut [u8; MAX_MESSAGE], &'b mut u64),
    ) -> Result<T, SealedFault> {
        self.works().map_err(|_| SealedFault::Status(1))?;
        let slot = core::slice::from_mut(slot);
        let encoded = match request {
            sealed::Request::Headers(_) => {
                let answer = sealed::HeadersResponse::default()
                    .with_copies(Handle::new(HANDLE))
                    .with_first(3)
                    .with_second(5)
                    .with_partition(77);
                adkos_wire::answer(&HEADER, Ok(&answer), 0, buffer, slot)
            }
            sealed::Request::ReplaceHeader(request) => {
                assert_eq!(request.header.raw(), HANDLE);
                let len = usize::try_from(request.length).unwrap();
                assert_eq!(len, self.given.borrow().len());
                self.place.set(Some(request.place));
                let answer = sealed::ReplaceHeaderResponse::default();
                adkos_wire::answer(&HEADER, Ok(&answer), 0, buffer, slot)
            }
            _ => unreachable!(),
        };
        let (len, handles) = encoded.unwrap();
        let (_, body) = Header::decode(&buffer[..len]).unwrap();
        Ok(adkos_wire::decode(body, &slot[..handles], 0).unwrap())
    }

    fn lend_block<T>(
        &self,
        _: &mut Block,
        _: impl FnOnce(u64) -> Result<T, SealedFault>,
    ) -> Result<T, SealedFault> {
        unreachable!()
    }

    fn answers(&self) -> Result<(), Fault> {
        self.works()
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

fn of(failure: directory::Failure) -> Fault {
    Fault::Failed(Refusal::Directory(failure))
}

fn of_file(failure: open_file::Failure) -> Fault {
    Fault::Failed(Refusal::File(failure))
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
    for len in [0, 1, 1000, 3 * 1000 + 1, LARGEST] {
        let data: Vec<u8> = (0..=u8::MAX).cycle().take(len).collect();
        storage.write("/file", &data).unwrap();
        assert_eq!(storage.read("/file"), Ok(data), "{len}");
    }
    assert_eq!(storage.read("/other"), Err("not found"));
}

#[test]
fn a_file_past_the_largest_is_not_read() {
    let storage = storage();
    for len in [LARGEST + 1000, 10 * LARGEST, 1 << 24] {
        storage.write("/file", &vec![7; len]).unwrap();
        assert_eq!(storage.read("/file"), Err("too large"), "{len}");
    }
}

#[test]
fn a_full_volume_still_takes_what_is_as_long_as_before() {
    let storage = storage();
    storage.write("/failures", b"0001").unwrap();
    storage.0.is_full.set(true);
    assert_eq!(storage.write("/failures", b"0002"), Ok(()));
    assert_eq!(storage.read("/failures"), Ok(b"0002".to_vec()));
    for path in ["/failures", "/new"] {
        assert_eq!(storage.write(path, b"3"), Err("storage full"));
    }
    assert_eq!(storage.read("/failures"), Ok(b"0002".to_vec()));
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
}

#[test]
fn each_fault_has_its_reason_in_every_call() {
    for (fault, reason) in [
        (of(directory::Failure::Failed), "storage device"),
        (of_file(open_file::Failure::Failed), "storage device"),
        (of(directory::Failure::NoRoom), "storage full"),
        (Fault::Failed(NO_ROOM), "storage full"),
        (of_file(open_file::Failure::TooLarge), "storage full"),
        (of(directory::Failure::BadName), "storage"),
        (Fault::Status(1), "storage"),
        (Fault::Channel(Error::NoMemory), NO_MEMORY),
        (Fault::Channel(Error::PeerClosed), "no storage"),
    ] {
        let storage = failing(fault);
        assert_eq!(storage.read("/file"), Err(reason));
        assert_eq!(storage.write("/file", b"data"), Err(reason));
        assert_eq!(storage.directory("/ana"), Err(reason));
        assert_eq!(Homes::remove(&storage, "/file"), Err(reason));
    }
}

#[test]
fn it_serves_the_volume_unless_its_channel_failed() {
    let storage = storage();
    assert_eq!(storage.serving(), Ok(()));
    let corrupt = failing(of(directory::Failure::Failed));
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

#[test]
fn the_headers_go_both_ways_whole() {
    let storage = storage();
    let copies = [vec![1; 3], vec![1; 5]];
    assert_eq!(storage.headers(), Ok((copies, 77)));
    for place in [0, 1] {
        assert_eq!(storage.replace_header(place, b"header"), Ok(()));
        assert_eq!(*storage.0.given.borrow(), b"header");
        assert_eq!(storage.0.place.get(), Some(place));
    }
    assert_eq!(storage.0.released.get(), 0, "files closes it");

    let storage = failing(Fault::Status(1));
    assert!(storage.headers().is_err());
    assert!(storage.is_written().is_err());
    assert!(storage.record_epoch(1).is_err());
    assert_eq!(storage.replace_header(0, b"header"), Err("storage"));
    assert_eq!(storage.0.released.get(), HANDLE);
}

#[test]
fn the_homes_are_the_directories_of_the_accounts_and_none_before_the_first() {
    let storage = Storage(Service::default());
    assert_eq!(storage.homes(), Ok(Vec::new()));
    for name in ["ana", "eva"] {
        storage.directory(&alloc::format!("{ROOT}/{name}")).unwrap();
    }
    storage.write("/users/file", b"no home").unwrap();
    assert_eq!(storage.homes(), Ok(vec!["ana".into(), "eva".into()]));
    storage.0.fault.set(Some(Fault::Channel(Error::PeerClosed)));
    assert_eq!(storage.homes(), Err(NO_STORAGE));
}

#[test]
fn more_accounts_than_are_listed_list_none() {
    let storage = Storage(Service::default());
    storage.directory("/users/ana").unwrap();
    for (more, listed) in [
        (0, true),
        (MAX_HOMES - 1, true),
        (MAX_HOMES, false),
        (10 * MAX_HOMES, false),
        (usize::MAX - 1, false),
    ] {
        storage.0.more.set(more);
        assert_eq!(storage.homes().is_ok(), listed, "{more}");
    }
    assert_eq!(storage.homes(), Err(NO_MEMORY));
    storage.0.more.set(0);
    assert_eq!(storage.homes(), Ok(vec!["ana".into()]));
}
