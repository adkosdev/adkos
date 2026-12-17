//! The page cache is one allocation made at mount: reading the whole disk and
//! rewriting a file many times afterwards allocates nothing that stays.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicIsize, Ordering};

use adkos_fs::{BLOCK, Device, Fs, Kind};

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
fn the_page_cache_never_grows_after_mount() {
    const BLOCKS: usize = 4096;
    let mut fs = Fs::format(Disk(vec![[0; BLOCK]; BLOCKS]), BLOCKS as u64).unwrap();
    let file = fs.create("/f", Kind::File).unwrap();
    let mut data = [0; BLOCK];
    let rewrite = |fs: &mut Fs<Disk>, round: u8| {
        fs.write(file, &[round; 2 * BLOCK]).unwrap();
        fs.read(file, 0, &mut [0; BLOCK]).unwrap();
    };
    rewrite(&mut fs, 0);
    let before = LIVE.load(Ordering::Relaxed);
    for round in 1..=255 {
        rewrite(&mut fs, round);
    }
    let path = "/f";
    let (inode, _, size) = fs.lookup(path).unwrap();
    assert_eq!((inode, size), (file, 2 * BLOCK as u64));
    fs.read(file, 0, &mut data).unwrap();
    assert_eq!(data, [255; BLOCK]);
    assert_eq!(LIVE.load(Ordering::Relaxed), before);
}
