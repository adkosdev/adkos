//! The page cache and the cache of verified tree nodes are each one
//! allocation made at mount: rewriting a file and making and removing a
//! directory many times afterwards allocates nothing that stays. The
//! allocation counter is shared by the whole binary, so this stays its only
//! test.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicIsize, Ordering};

use adkos_fs::{BLOCK, Device, Fs, Kind, SEAL_KEY};

/// Bytes allocated and not yet freed.
static LIVE: AtomicIsize = AtomicIsize::new(0);

struct Counting;

// SAFETY: every call is passed on to the system allocator unchanged.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        LIVE.fetch_add(layout.size().cast_signed(), Ordering::Relaxed);
        // SAFETY: the caller's contract for `alloc` holds unchanged.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size().cast_signed(), Ordering::Relaxed);
        // SAFETY: the caller's contract for `dealloc` holds unchanged.
        unsafe { System.dealloc(block, layout) }
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

struct Disk(Vec<[u8; BLOCK]>);

impl Device for Disk {
    fn read(&mut self, block: u64, data: &mut [u8; BLOCK]) -> bool {
        usize::try_from(block)
            .ok()
            .and_then(|block| self.0.get(block))
            .map(|stored| *data = *stored)
            .is_some()
    }

    fn write(&mut self, block: u64, data: &[u8; BLOCK]) -> bool {
        usize::try_from(block)
            .ok()
            .and_then(|block| self.0.get_mut(block))
            .map(|stored| *stored = *data)
            .is_some()
    }

    fn flush(&mut self) -> bool {
        true
    }
}

#[test]
#[cfg_attr(miri, ignore = "a thousand sealed rounds outlast the Miri job")]
fn the_caches_never_grow_after_mount() {
    const BLOCKS: usize = 65536;
    let disk = Disk(vec![[0; BLOCK]; BLOCKS]);
    let mut fs = Fs::format_sealed(disk, BLOCKS as u64, [1; 16], [2; SEAL_KEY]).unwrap();
    let file = fs.create("/f", Kind::File).unwrap();
    let live = |fs: &mut Fs<Disk>, round: u8| {
        fs.write(file, &[round; 2 * BLOCK]).unwrap();
        fs.read(file, 0, &mut [0; BLOCK]).unwrap();
        fs.create("/d", Kind::Directory).unwrap();
        fs.remove("/d").unwrap();
    };
    live(&mut fs, 0);
    let before = LIVE.load(Ordering::Relaxed);
    for round in 1..=1000_u16 {
        live(&mut fs, round.to_le_bytes()[0]);
    }
    let (inode, _, size) = fs.lookup("/f").unwrap();
    assert_eq!((inode, size), (file, 2 * BLOCK as u64));
    let mut data = [0; BLOCK];
    fs.read(file, 0, &mut data).unwrap();
    assert_eq!(data, [1000_u16.to_le_bytes()[0]; BLOCK]);
    assert_eq!(LIVE.load(Ordering::Relaxed), before);
}
