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
use adkos_protocols::file;
use adkos_serve::file::{LentMemory, answer};
use adkos_wire::{Bytes, Handle, Text};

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

/// Lent memory that takes what fits and drops the rest.
struct Window([u8; 64]);

impl LentMemory for Window {
    fn write(&mut self, _: u64, offset: u64, bytes: &[u8]) -> bool {
        let at = usize::try_from(offset).unwrap_or(usize::MAX);
        let room = self.0.get_mut(at..).unwrap_or_default();
        let len = bytes.len().min(room.len());
        room.get_mut(..len)
            .zip(bytes.get(..len))
            .map(|(room, bytes)| room.copy_from_slice(bytes))
            .is_some()
    }
}

fn path(at: &str) -> Text<'_, { file::MAX_PATH }> {
    Text(at)
}

const VOLUME_BLOCKS: u64 = 1024;
/// Rounds until the memory held is at its most: `files` keeps what the log of
/// the volume has until it is full, and then starts again.
const WARM_UP: usize = 100;
/// Rounds counted after those, through all of the volume.
const ROUNDS: usize = 400;

/// One round of what a program with a lent file and the shell ask: the
/// file is set, read, mapped and appended to, and a directory made and
/// removed.
fn round(ask: &mut impl FnMut(file::Request<'_>) -> String) {
    let text = [b'h'; 700];
    let at = path("/lifecycle.txt");
    let requests = [
        file::Request::Set(
            file::SetRequest::default()
                .with_path(at)
                .with_data(Bytes(&text)),
        ),
        file::Request::Get(file::GetRequest::default().with_path(at)),
        file::Request::Map(
            file::MapRequest::default()
                .with_path(at)
                .with_into(Handle::new(1)),
        ),
        file::Request::Write(
            file::WriteRequest::default()
                .with_path(at)
                .with_offset(700)
                .with_data(Bytes(b"!")),
        ),
        file::Request::NewDirectory(file::NewDirectoryRequest::default().with_path(path("/dir"))),
        file::Request::Remove(file::RemoveRequest::default().with_path(path("/dir"))),
    ];
    for request in requests {
        let reply = ask(request);
        assert!(!reply.starts_with("Failed"), "{reply}");
    }
}

#[test]
#[cfg_attr(miri, ignore = "the rounds that fill the log take too long")]
fn files_answer_the_same_requests_forever_in_the_memory_of_the_first() {
    let mut disk = Memory::new(VOLUME_BLOCKS);
    for number in 0..VOLUME_BLOCKS {
        disk.blocks.insert(number, Box::new([0; BLOCK]));
    }
    let Ok(mut files) = new_files(&mut disk) else {
        panic!("a volume is made in memory");
    };
    let mut lent = Window([0; 64]);
    let (mut data, mut listed) = ([0; file::MAX_DATA], Vec::new());
    let mut ask = |request: file::Request<'_>| {
        let reply = answer(
            &mut files,
            &mut lent,
            false,
            &request,
            &mut data,
            &mut listed,
        );
        format!("{reply:?}")
    };
    let mut most = 0;
    for _ in 0..WARM_UP {
        round(&mut ask);
        most = most.max(held());
    }
    for counted in 1..=ROUNDS {
        round(&mut ask);
        let now = held();
        assert!(
            now <= most,
            "after {counted} more rounds files hold {now} bytes, before them at most {most}"
        );
    }
}
