//! A service runs for as long as the machine does, so the memory it holds
//! must stop growing once it has warmed up: the same requests, answered
//! again and again, may reuse what the first answers took but never take
//! more. These tests count the bytes the answering thread holds on the heap.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use adkos_crypto::{Secret, Xts};
use adkos_fs::v7::crypt::Keys;
use adkos_fs::v7::files::Files;
use adkos_fs::v7::memory::Memory;
use adkos_fs::v7::volume::{Error, Identity, New, Volume};
use adkos_fs::v7::{BLOCK, KEY};
use adkos_protocols::{directory, open_file};
use adkos_serve::channels::Channels;
use adkos_serve::directory::{Pairs, Service};
use adkos_serve::open_file::Memories;
use adkos_wire::{Bytes, Handle, Header, Kind, MAX_HANDLES, MAX_MESSAGE, Text};

thread_local! {
    static HELD: Cell<isize> = const { Cell::new(0) };
}

/// The system allocator, counting what each thread holds.
struct Counting;

fn count(change: isize) {
    HELD.with(|held| held.set(held.get().wrapping_add(change)));
}

fn size(layout: Layout) -> isize {
    isize::try_from(layout.size()).unwrap_or(isize::MAX)
}

// SAFETY: every call goes on to `System` unchanged; the count only follows it.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        count(size(layout));
        // SAFETY: the caller's layout goes on to `System` as it came.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        count(size(layout).wrapping_neg());
        // SAFETY: `block` came from `alloc` above, so from `System`, with `layout`.
        unsafe { System.dealloc(block, layout) }
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

fn held() -> isize {
    HELD.with(Cell::get)
}

/// The files of a new volume in `memory`.
fn new_files(memory: &mut Memory) -> Result<Files<&mut Memory>, Error> {
    let key = || Secret::new([7; KEY]);
    let keys = Keys {
        data: Xts::new(&[7; 64]),
        tag: key(),
        superblock: key(),
        digest: key(),
        log: key(),
    };
    let identity = Identity {
        suite: 1,
        volume: [1; 32],
        available: memory.len,
    };
    let new = New {
        name_key: [3; 16],
        epoch: 0,
        header_generation: 1,
        created: 0,
    };
    Volume::create(memory, keys, identity, &new).and_then(Files::mount)
}

/// Channels by number, of which none is really open, and one memory lent.
struct Ends {
    made: u64,
    lent: [u8; 1024],
}

impl Pairs for Ends {
    fn pair(&mut self) -> Option<[u64; 2]> {
        self.made = self.made.checked_add(2)?;
        Some([self.made, self.made.checked_add(1)?])
    }

    fn close(&mut self, _: u64) {}
}

impl Memories for Ends {
    fn size(&mut self, _: u64) -> Option<u64> {
        Some(self.lent.len() as u64)
    }

    fn read(&mut self, _: u64, at: u64, bytes: &mut [u8]) -> bool {
        let from = usize::try_from(at).ok().and_then(|at| self.lent.get(at..));
        let from = from.and_then(|from| from.get(..bytes.len()));
        from.map(|from| bytes.copy_from_slice(from)).is_some()
    }

    fn write(&mut self, _: u64, at: u64, bytes: &[u8]) -> bool {
        let into = usize::try_from(at)
            .ok()
            .and_then(|at| self.lent.get_mut(at..));
        let into = into.and_then(|into| into.get_mut(..bytes.len()));
        into.map(|into| into.copy_from_slice(bytes)).is_some()
    }

    fn end(&mut self, _: u64) {}
}

/// What `files` keeps while it serves the shell.
struct Served<'d> {
    files: Files<&'d mut Memory>,
    channels: Channels,
    ends: Ends,
}

impl<'d> Served<'d> {
    fn ask(&mut self, on: u64, request: &directory::Request<'_>) {
        let header = header(directory::PROTOCOL, request.method());
        self.answered(|service, answer| service.answer((on, &header), request, answer));
    }

    fn ask_file(&mut self, on: u64, request: &open_file::Request<'_>) {
        let header = header(open_file::PROTOCOL, request.method());
        self.answered(|service, answer| service.answer_file((on, &header), request, answer));
    }

    fn answered(
        &mut self,
        ask: impl FnOnce(
            &mut Service<'_, &'d mut Memory, Ends>,
            (u32, &mut [u8], &mut [u64]),
        ) -> Result<(usize, usize), adkos_wire::Error>,
    ) {
        let (mut bytes, mut handles) = ([0; MAX_MESSAGE], [0; MAX_HANDLES]);
        let answer = ask(&mut self.service(), (0, &mut bytes, &mut handles));
        assert!(answer.is_ok(), "{answer:?}");
        let told = Header::decode(&bytes).map(|(header, _)| header.kind);
        assert_eq!(told, Ok(Kind::Response), "{bytes:?}");
    }

    fn service(&mut self) -> Service<'_, &'d mut Memory, Ends> {
        Service {
            files: &mut self.files,
            channels: &mut self.channels,
            pairs: &mut self.ends,
            now: 0,
        }
    }
}

const fn header(protocol: u32, method: u32) -> Header {
    Header {
        kind: Kind::Request,
        protocol,
        method,
        transaction: 1,
    }
}

const SHELL: u64 = 1;
const VOLUME_BLOCKS: u64 = 1024;
/// Rounds until the memory held is at its most: `files` keeps what the log of
/// the volume has until it is full, and then starts again.
const WARM_UP: usize = 100;
/// Rounds counted after those, through all of the volume.
const ROUNDS: usize = 400;

/// One round of what the shell and a program with a lent file ask: a file is
/// made, written, read, read into lent memory, replaced by one made aside and
/// closed, and a directory made, listed and removed.
fn round(served: &mut Served<'_>) {
    let text = [b'h'; 700];
    let open = directory::OpenRequest::default()
        .with_path(Text("lifecycle.txt"))
        .with_how(directory::How::MAKE.union(directory::How::EMPTY))
        .with_rights(directory::Rights::READ.union(directory::Rights::WRITE));
    served.ask(SHELL, &directory::Request::Open(open));
    let file = served.ends.made;
    let write = open_file::WriteRequest::default().with_data(Bytes(&text));
    let lend = open_file::LendMemoryRequest::default().with_memory(Handle::new(1));
    let read = open_file::ReadRequest::default().with_most(700);
    let into = open_file::ReadIntoRequest::default().with_most(700);
    for request in [
        open_file::Request::Write(write),
        open_file::Request::Read(read),
        open_file::Request::LendMemory(lend),
        open_file::Request::ReadInto(into),
        open_file::Request::Aside(open_file::AsideRequest::default()),
    ] {
        served.ask_file(file, &request);
    }
    let aside = served.ends.made;
    let place = open_file::PlaceRequest::default();
    for request in [
        open_file::Request::Write(write),
        open_file::Request::Place(place),
    ] {
        served.ask_file(aside, &request);
    }
    for channel in [file, aside] {
        served.service().close(channel);
    }
    let path = Text("dir");
    let remove = directory::RemoveRequest::default()
        .with_path(path)
        .with_kind(directory::Kind::Directory);
    for request in [
        directory::Request::Make(directory::MakeRequest::default().with_path(path)),
        directory::Request::List(directory::ListRequest::default()),
        directory::Request::Remove(remove),
    ] {
        served.ask(SHELL, &request);
    }
}

#[test]
#[cfg_attr(miri, ignore = "the rounds that fill the log take too long")]
fn files_answer_the_same_requests_forever_in_the_memory_of_the_first() {
    let mut disk = Memory::new(VOLUME_BLOCKS);
    for number in 0..VOLUME_BLOCKS {
        disk.blocks.insert(number, Box::new([0; BLOCK]));
    }
    let Ok(files) = new_files(&mut disk) else {
        panic!("a volume is made in memory");
    };
    let mut served = Served {
        files,
        channels: Channels::of_volume(SHELL, 2),
        ends: Ends {
            made: 100,
            lent: [0; 1024],
        },
    };
    let mut most = 0;
    for _ in 0..WARM_UP {
        round(&mut served);
        most = most.max(held());
    }
    for counted in 1..=ROUNDS {
        round(&mut served);
        let now = held();
        assert!(
            now <= most,
            "after {counted} more rounds files hold {now} bytes, before them at most {most}"
        );
    }
}
