//! A service runs for as long as the machine does, so the memory it holds
//! must stop growing once it has warmed up: the same requests, answered
//! again and again, may reuse what the first answers took but never take
//! more. These tests count the bytes the answering thread holds on the heap.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use adkos_fs::{BLOCK, Device, Fs};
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

struct Volume(Vec<[u8; BLOCK]>);

impl Device for &mut Volume {
    fn read(&mut self, block: u64, data: &mut [u8; BLOCK]) -> bool {
        let stored = usize::try_from(block).ok().and_then(|at| self.0.get(at));
        stored.inspect(|stored| *data = **stored).is_some()
    }

    fn write(&mut self, block: u64, data: &[u8; BLOCK]) -> bool {
        let stored = usize::try_from(block)
            .ok()
            .and_then(|at| self.0.get_mut(at));
        stored.map(|stored| *stored = *data).is_some()
    }

    fn flush(&mut self) -> bool {
        true
    }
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

/// The volume is eight times the block cache, so that the rounds, which
/// write every file to fresh blocks, pass through all of it.
const VOLUME_BLOCKS: usize = 4096;
/// Rounds counted after the first: enough for the writes to wrap around
/// the volume. Miri interprets each round thousands of times slower, so it
/// counts only the first few, where a cache that grows shows already.
const ROUNDS: usize = if cfg!(miri) { 4 } else { 400 };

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
fn files_answer_the_same_requests_forever_in_the_memory_of_the_first() {
    let mut volume = Volume(vec![[0; BLOCK]; VOLUME_BLOCKS]);
    let mut fs = Fs::format(&mut volume, u64::try_from(VOLUME_BLOCKS).unwrap()).unwrap();
    let mut lent = Window([0; 64]);
    let (mut data, mut listed) = ([0; file::MAX_DATA], Vec::new());
    let mut ask = |request: file::Request<'_>| {
        let reply = answer(&mut fs, &mut lent, false, &request, &mut data, &mut listed);
        format!("{reply:?}")
    };
    round(&mut ask);
    let first = held();
    for counted in 1..=ROUNDS {
        round(&mut ask);
        let now = held();
        assert!(
            now <= first,
            "after {counted} more rounds files hold {now} bytes, after the first {first}"
        );
    }
}
