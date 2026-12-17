//! Coverage: at least 1310 code edges
//!
//! An adkfs volume as a hostile disk or a power cut may leave it. Random
//! bytes never get past the superblock's checks, and libFuzzer's inputs are
//! too short to hold a volume, so the target starts from real volumes, one
//! plain and one sealed, with directories, small and large files and a
//! directory of many names. The input may cut the power partway through one
//! more change, after any number of block writes, so the journal is left
//! half written, then flips bytes anywhere on the disk. The volume is then
//! mounted, with its seal key when it was made sealed, every directory and
//! the start of every file is read, and a file is created, written and
//! removed. Nothing may panic.
//!
//! Input: the low bit of byte 0 picks the sealed volume; bytes 1 and 2, little
//! endian, are 0 for no cut or n to cut after n - 1 writes; each further four
//! bytes are a 24-bit offset, taken modulo the disk size, and the mask that
//! byte is XORed with.
#![no_main]

use std::sync::LazyLock;

use adkos_fs::{BLOCK, Device, Error, Fs, Kind, SEAL_KEY};
use libfuzzer_sys::fuzz_target;

const BLOCKS: u64 = 2048;
const NAME_KEY: [u8; 16] = [0x17; 16];
const SEAL: [u8; SEAL_KEY] = [0x5a; SEAL_KEY];
/// The most paths [`walk`] looks up, so a directory cycle on a damaged
/// volume cannot keep it going.
const MAX_VISITS: usize = 256;

/// A disk in memory. Once `writes_left` reaches 0, writes are lost but
/// reported done, as a disk cache loses them when the power goes.
#[derive(Clone)]
struct Image {
    blocks: Vec<[u8; BLOCK]>,
    writes_left: Option<usize>,
}

impl Device for &mut Image {
    fn read(&mut self, block: u64, data: &mut [u8; BLOCK]) -> bool {
        usize::try_from(block)
            .ok()
            .and_then(|block| self.blocks.get(block))
            .map(|stored| data.copy_from_slice(stored))
            .is_some()
    }

    fn write(&mut self, block: u64, data: &[u8; BLOCK]) -> bool {
        match &mut self.writes_left {
            Some(0) => return true,
            Some(left) => *left -= 1,
            None => {}
        }
        usize::try_from(block)
            .ok()
            .and_then(|block| self.blocks.get_mut(block))
            .map(|stored| stored.copy_from_slice(data))
            .is_some()
    }

    fn flush(&mut self) -> bool {
        true
    }
}

/// Fills a fresh volume: nested directories, files of one, several and
/// many blocks, and a directory with enough names to split its trie.
fn populate(fs: &mut Fs<&mut Image>) -> Result<(), Error> {
    fs.create("/docs", Kind::Directory)?;
    fs.create("/docs/old", Kind::Directory)?;
    for (path, len) in [
        ("/small", 40),
        ("/docs/note", 1500),
        ("/docs/old/big", 20_000),
    ] {
        let inode = fs.create(path, Kind::File)?;
        fs.write(inode, &vec![0xa5; len])?;
    }
    fs.create("/many", Kind::Directory)?;
    for index in 0..40 {
        fs.create(&format!("/many/name-{index}"), Kind::File)?;
    }
    fs.remove("/many/name-7")?;
    Ok(())
}

fn volume(sealed: bool) -> Image {
    let mut image = Image {
        blocks: vec![[0; BLOCK]; BLOCKS as usize],
        writes_left: None,
    };
    let mut fs = if sealed {
        Fs::format_sealed(&mut image, BLOCKS, NAME_KEY, SEAL)
    } else {
        Fs::format_with_key(&mut image, BLOCKS, NAME_KEY)
    }
    .expect("a fresh volume formats");
    if let Err(error) = populate(&mut fs) {
        panic!("a fresh volume takes its files: {error:?}");
    }
    drop(fs);
    image
}

static VOLUMES: LazyLock<[Image; 2]> = LazyLock::new(|| [volume(false), volume(true)]);

/// Mounts the volume, with its seal key when it was made sealed. A volume
/// whose magic was flipped to the other kind is refused.
fn mount(image: &mut Image, sealed: bool) -> Result<Fs<&mut Image>, Error> {
    if sealed {
        Fs::mount_sealed(image, SEAL)
    } else {
        Fs::mount(image)
    }
}

/// One more change, which the power cuts after `writes` block writes.
fn cut_during_a_change(image: &mut Image, sealed: bool, writes: usize) {
    image.writes_left = Some(writes);
    if let Ok(mut fs) = mount(image, sealed) {
        let _ = fs
            .lookup("/docs/note")
            .and_then(|(inode, _, _)| fs.write(inode, &[9; 6000]));
        let _ = fs.rename("/small", "/docs/old/small");
        let _ = fs.remove("/many/name-3");
    }
    image.writes_left = None;
}

/// Reads every directory and file it can reach from the root.
fn walk(fs: &mut Fs<&mut Image>) {
    let mut pending = vec![String::from("/")];
    let mut visits = 0;
    while let Some(path) = pending.pop() {
        visits += 1;
        if visits > MAX_VISITS {
            break;
        }
        let Ok((inode, kind, _)) = fs.lookup(&path) else {
            continue;
        };
        if kind == Kind::File {
            let mut buffer = [0; 4096];
            let _ = fs.read(inode, 0, &mut buffer);
            continue;
        }
        let mut names = Vec::new();
        let _ = fs.list(inode, |entry| names.push(String::from(entry.name)));
        for name in names {
            pending.push(format!("{}/{name}", path.trim_end_matches('/')));
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&[variant, cut_low, cut_high], flips)) = data.split_first_chunk::<3>() else {
        return;
    };
    let sealed = variant & 1 == 1;
    let mut image = VOLUMES[usize::from(sealed)].clone();
    let cut = usize::from(u16::from_le_bytes([cut_low, cut_high]));
    if cut != 0 {
        cut_during_a_change(&mut image, sealed, cut - 1);
    }
    let bytes = image.blocks.len() * BLOCK;
    for flip in flips.chunks_exact(4) {
        let at = u32::from_le_bytes([flip[0], flip[1], flip[2], 0]) as usize % bytes;
        image.blocks[at / BLOCK][at % BLOCK] ^= flip[3];
    }
    let Ok(mut fs) = mount(&mut image, sealed) else {
        return;
    };
    walk(&mut fs);
    if let Ok(inode) = fs.create("/fuzz", Kind::File) {
        let _ = fs.write(inode, &[1; 3000]);
    }
    let _ = fs.remove("/fuzz");
});
