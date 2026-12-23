extern crate std;

use std::string::String;
use std::vec::Vec;

use super::{BLOCK, Device, Entry, Error, Fs, Kind, MAX_FILE};

#[derive(Default, Clone)]
struct Disk {
    blocks: Vec<[u8; BLOCK]>,
    broken: bool,
    writes_left: Option<usize>,
}

impl Device for &mut Disk {
    fn read(&mut self, block: u64, data: &mut [u8; BLOCK]) -> bool {
        let found = self
            .blocks
            .get(usize::try_from(block).unwrap_or(usize::MAX))
            .filter(|_| !self.broken);
        found
            .inspect(|stored| data.copy_from_slice(&stored[..]))
            .is_some()
    }

    fn write(&mut self, block: u64, data: &[u8; BLOCK]) -> bool {
        if let Some(left) = self.writes_left.as_mut() {
            if *left == 0 {
                return false;
            }
            *left = left.checked_sub(1).unwrap();
        }
        let broken = self.broken;
        self.blocks
            .get_mut(usize::try_from(block).unwrap_or(usize::MAX))
            .filter(|_| !broken)
            .map(|stored| *stored = *data)
            .is_some()
    }

    fn flush(&mut self) -> bool {
        !self.broken
    }
}

fn disk(blocks: usize) -> Disk {
    Disk {
        blocks: std::vec![[0xee; BLOCK]; blocks],
        broken: false,
        writes_left: None,
    }
}

/// Miri runs every block operation thousands of times slower, so the sizes and
/// loop counts that only add volume shrink under it.
const fn scaled(full: usize, miri: usize) -> usize {
    if cfg!(miri) { miri } else { full }
}

/// Whether the volume is sealed, in tests of both kinds; Miri takes minutes for
/// each sealed volume and sees the same steps of the journal in a plain one.
const KINDS: &[bool] = if cfg!(miri) { &[false] } else { &[false, true] };

/// How many tests share each long sweep of cases, so that a test runner
/// spreads one sweep over its cores; test `part` takes every `PARTS`th case
/// from the `part`th.
const PARTS: usize = 4;

fn names(fs: &mut Fs<&mut Disk>, path: &str) -> Vec<(String, Kind, u64)> {
    let (inode, _, _) = fs.lookup(path).unwrap();
    let mut found = Vec::new();
    fs.list(inode, |Entry { name, kind, size }| {
        found.push((name.into(), kind, size));
    })
    .unwrap();
    found
}

#[test]
fn files_and_directories_survive_a_remount() {
    let (blocks, len) = (scaled(8192, 1024), scaled(3 << 20, 64 << 10));
    let mut disk = disk(blocks);
    let mut fs = Fs::format(&mut disk, blocks as u64).unwrap();
    fs.create("/notes", Kind::Directory).unwrap();
    let file = fs.create("/notes/todo.txt", Kind::File).unwrap();
    fs.write(file, b"write the file system").unwrap();
    let big = fs.create("/big", Kind::File).unwrap();
    let data: Vec<u8> = (0..251).cycle().take(len).collect();
    fs.write(big, &data).unwrap();
    let mut fs = Fs::mount(&mut disk).unwrap();
    assert!(!fs.recovered());
    assert_eq!(
        names(&mut fs, "/"),
        [
            ("notes".into(), Kind::Directory, 512),
            ("big".into(), Kind::File, len as u64)
        ]
    );
    let (inode, kind, size) = fs.lookup("notes/todo.txt").unwrap();
    assert_eq!((kind, size), (Kind::File, 21));
    let mut text = [0; 64];
    assert_eq!(fs.read(inode, 6, &mut text).unwrap(), 15);
    assert_eq!(&text[..15], b"the file system");
    let mut back = std::vec![0; len + 10];
    assert_eq!(fs.read(big, 0, &mut back).unwrap(), len);
    assert_eq!(back[..len], data[..]);
    assert_eq!(fs.write_at(big, MAX_FILE, b"x"), Err(Error::TooLarge));
}

const CHUNK: usize = 64 * 1024;

#[test]
fn removing_frees_blocks_and_slots() {
    let mut disk = disk(1024);
    let mut fs = Fs::format(&mut disk, 1024).unwrap();
    for round in (0..20u8).take(scaled(20, 3)) {
        let file = fs.create("/a", Kind::File).unwrap();
        fs.write(file, &std::vec![round; 40 * BLOCK]).unwrap();
        fs.remove("/a").unwrap();
    }
    fs.create("/b", Kind::File).unwrap();
    assert_eq!(names(&mut fs, "/"), [("b".into(), Kind::File, 0)]);
    let file = fs.create("/c", Kind::File).unwrap();
    fs.write(file, &std::vec![1; 400 * BLOCK]).unwrap();
    let mut offset = 0;
    let full = loop {
        match fs.write_at(file, offset, &std::vec![1; 100 * BLOCK]) {
            Ok(()) => offset += 100 * 512,
            Err(error) => break error,
        }
    };
    assert_eq!(full, Error::Full);
    fs.remove("/c").unwrap();
    let file = fs.create("/d", Kind::File).unwrap();
    fs.write(file, &std::vec![2; 100 * BLOCK]).unwrap();
}

fn state(disk: &mut Disk) -> (Vec<(String, Kind, u64)>, Vec<u8>, bool) {
    disk.writes_left = None;
    let mut fs = Fs::mount(disk).unwrap();
    let listed = names(&mut fs, "/");
    let mut data = Vec::new();
    if let Ok((inode, _, size)) = fs.lookup("/log") {
        data.resize(usize::try_from(size).unwrap(), 0);
        fs.read(inode, 0, &mut data).unwrap();
    }
    (listed, data, fs.recovered())
}

#[test]
fn every_crash_point_leaves_the_old_or_the_new_state() {
    let mut base = disk(1024);
    let mut fs = Fs::format(&mut base, 1024).unwrap();
    let log = fs.create("/log", Kind::File).unwrap();
    fs.write(log, &[7; 3000]).unwrap();
    let before = state(&mut base);
    for budget in 0.. {
        assert!(budget < 1000, "no write budget lets the operations finish");
        let mut disk = Disk {
            blocks: base.blocks.clone(),
            broken: false,
            writes_left: Some(budget),
        };
        let mut fs = Fs::mount(&mut disk).unwrap();
        let done = fs.write_at(log, 2000, &[9; 2500]).is_ok() && fs.remove("/log").is_ok();
        let mut later = fs.write_at(0, 0, b"x").map(drop);
        if done {
            assert_eq!(later, Err(Error::IsDirectory));
            assert!(budget > 10);
            break;
        }
        later = later.or(Err(Error::Device));
        assert_eq!(later, Err(Error::Device));
        let (listed, data, _) = state(&mut disk);
        let mut middle = std::vec![7; 2000];
        middle.extend([9; 2500]);
        let valid = (listed.clone(), data.clone()) == (before.0.clone(), before.1.clone())
            || (listed.len() == 1 && data == middle)
            || listed.is_empty();
        assert!(
            valid,
            "budget {budget} left {listed:?} with {} bytes",
            data.len()
        );
    }
}

#[test]
fn a_damaged_journal_is_ignored_and_a_full_one_is_replayed() {
    let mut base = disk(1024);
    let mut fs = Fs::format(&mut base, 1024).unwrap();
    let log = fs.create("/log", Kind::File).unwrap();
    fs.write(log, &[7; 600]).unwrap();
    let journal_writes = 3 + 4;
    let mut disk = Disk {
        blocks: base.blocks.clone(),
        broken: false,
        writes_left: Some(journal_writes),
    };
    let mut fs = Fs::mount(&mut disk).unwrap();
    assert_eq!(fs.write_at(log, 0, &[8; 600]), Err(Error::Device));
    let mut damaged = Disk {
        blocks: disk.blocks.clone(),
        broken: false,
        writes_left: None,
    };
    damaged.blocks[5][0] ^= 1;
    let (_, data, recovered) = state(&mut damaged);
    assert_eq!((data, recovered), (std::vec![7; 600], false));
    let (_, data, recovered) = state(&mut disk);
    assert_eq!((data, recovered), (std::vec![8; 600], true));
    assert!(!state(&mut disk).2);
}

#[test]
fn bad_requests_are_refused() {
    let mut disk = disk(256);
    let mut fs = Fs::format(&mut disk, 256).unwrap();
    fs.create("/dir", Kind::Directory).unwrap();
    let file = fs.create("/dir/file", Kind::File).unwrap();
    let cases = [
        fs.create("/dir", Kind::File).map(drop),
        fs.create("/dir/file/x", Kind::File).map(drop),
        fs.create("/missing/x", Kind::File).map(drop),
        fs.create("/bad name", Kind::File).map(drop),
        fs.create("/", Kind::Directory).map(drop),
        fs.create(&"n".repeat(256), Kind::File).map(drop),
        fs.create("/dir/..", Kind::File).map(drop),
        fs.remove("/dir"),
        fs.remove("/nothing"),
        fs.lookup("/dir/file/x").map(drop),
        fs.write(0, b"x"),
        fs.list(file, |_| ()),
    ];
    assert_eq!(
        cases,
        [
            Err(Error::Exists),
            Err(Error::NotDirectory),
            Err(Error::NotFound),
            Err(Error::BadName),
            Err(Error::BadName),
            Err(Error::BadName),
            Err(Error::BadName),
            Err(Error::NotEmpty),
            Err(Error::NotFound),
            Err(Error::NotDirectory),
            Err(Error::IsDirectory),
            Err(Error::NotDirectory),
        ]
    );
    assert_eq!(Fs::format(&mut disk, 4).map(drop), Err(Error::Full));
    let mut blank = super::tests::disk(16);
    assert_eq!(Fs::mount(&mut blank).map(drop), Err(Error::Corrupt));
    blank.broken = true;
    assert_eq!(Fs::mount(&mut blank).map(drop), Err(Error::Device));
}

impl<D: Device> Fs<D> {
    fn free(&mut self) -> u64 {
        (0..self.blocks)
            .filter(|&block| !self.used(block).unwrap())
            .count() as u64
    }
}

fn fill(fs: &mut Fs<&mut Disk>, file: u32, data: &[u8]) {
    for (index, chunk) in data.chunks(CHUNK).enumerate() {
        fs.write_at(
            file,
            u64::try_from(index.checked_mul(CHUNK).unwrap()).unwrap(),
            chunk,
        )
        .unwrap();
    }
}

fn content(fs: &mut Fs<&mut Disk>, path: &str) -> Vec<u8> {
    let (inode, _, size) = fs.lookup(path).unwrap();
    let mut data = std::vec![0; usize::try_from(size).unwrap()];
    assert_eq!(fs.read(inode, 0, &mut data).unwrap(), data.len());
    data
}

#[test]
fn large_files_use_few_extents_and_free_everything() {
    let blocks = scaled(24576, 1024);
    let mut disk = disk(blocks);
    let mut fs = Fs::format(&mut disk, blocks as u64).unwrap();
    let big = fs.create("/big", Kind::File).unwrap();
    let empty = fs.free();
    let data: Vec<u8> = (0..253).cycle().take(scaled(10 << 20, 256 << 10)).collect();
    fill(&mut fs, big, &data);
    let node = fs.load(big).unwrap();
    assert_eq!((node.chain, node.extents[1].len), (0, 0));
    let mut fs = Fs::mount(&mut disk).unwrap();
    assert_eq!(content(&mut fs, "/big"), data);
    fs.write(big, b"short").unwrap();
    assert_eq!(content(&mut fs, "/big"), b"short");
    fs.remove("/big").unwrap();
    assert_eq!(fs.free(), empty);
}

#[test]
fn fragmented_files_chain_their_extents() {
    let mut disk = disk(4096);
    let mut fs = Fs::format(&mut disk, 4096).unwrap();
    let a = fs.create("/a", Kind::File).unwrap();
    let b = fs.create("/b", Kind::File).unwrap();
    let empty = fs.free();
    let count = scaled(300, 30) as u64;
    for index in 0..count {
        let byte = u8::try_from(index % 251).unwrap();
        fs.write_at(a, index * 512, &[byte; BLOCK]).unwrap();
        fs.write_at(b, index * 512, &[!byte; BLOCK]).unwrap();
    }
    assert_ne!(fs.load(a).unwrap().chain, 0);
    let mut fs = Fs::mount(&mut disk).unwrap();
    let expected: Vec<u8> = (0..count)
        .flat_map(|index| [u8::try_from(index % 251).unwrap(); BLOCK])
        .collect();
    assert_eq!(content(&mut fs, "/a"), expected);
    fs.remove("/a").unwrap();
    let inverted: Vec<u8> = expected.iter().map(|byte| !byte).collect();
    assert_eq!(content(&mut fs, "/b"), inverted);
    fs.remove("/b").unwrap();
    assert_eq!(fs.free(), empty);
}

#[test]
fn a_crash_while_removing_a_large_file_leaks_nothing() {
    let blocks = scaled(16384, 2048);
    let mut base = disk(blocks);
    let mut fs = Fs::format(&mut base, blocks as u64).unwrap();
    let file = fs.create("/log", Kind::File).unwrap();
    let empty = fs.free();
    let data: Vec<u8> = (0..241).cycle().take(scaled(5 << 20, 256 << 10)).collect();
    fill(&mut fs, file, &data);
    for budget in 0.. {
        let mut disk = Disk {
            blocks: base.blocks.clone(),
            broken: false,
            writes_left: Some(budget),
        };
        let done = Fs::mount(&mut disk).unwrap().remove("/log").is_ok();
        disk.writes_left = None;
        let mut fs = Fs::mount(&mut disk).unwrap();
        if fs.lookup("/log").is_ok() {
            assert_eq!(content(&mut fs, "/log"), data);
        } else {
            assert_eq!(fs.free(), empty, "budget {budget}");
        }
        if done {
            break;
        }
    }
}

#[test]
fn large_directories_find_long_names() {
    let (blocks, count) = (scaled(16384, 2048), scaled(600, 60));
    let mut disk = disk(blocks);
    let mut fs = Fs::format(&mut disk, blocks as u64).unwrap();
    fs.create("/dir", Kind::Directory).unwrap();
    let name = |index: usize| std::format!("{index:04}-{}-ñ", "x".repeat(200 + index % 40));
    for index in 0..count {
        fs.create(&std::format!("/dir/{}", name(index)), Kind::File)
            .unwrap();
    }
    assert_eq!(
        fs.create(&std::format!("/dir/{}", name(7)), Kind::File),
        Err(Error::Exists)
    );
    for index in (0..count).step_by(2) {
        fs.remove(&std::format!("/dir/{}", name(index))).unwrap();
    }
    let mut fs = Fs::mount(&mut disk).unwrap();
    let listed = names(&mut fs, "/dir");
    let mut distinct: Vec<&str> = listed.iter().map(|(name, _, _)| name.as_str()).collect();
    distinct.sort_unstable();
    distinct.dedup();
    assert_eq!((listed.len(), distinct.len()), (count / 2, count / 2));
    for index in 0..count {
        let found = fs.lookup(&std::format!("/dir/{}", name(index)));
        assert_eq!(found.is_ok(), index % 2 == 1, "{index}");
    }
    assert!(
        listed
            .iter()
            .all(|(name, kind, _)| name.len() > 200 && *kind == Kind::File)
    );
    let longest = "n".repeat(255);
    fs.create(&std::format!("/dir/{longest}"), Kind::Directory)
        .unwrap();
    fs.lookup(&std::format!("/dir/{longest}")).unwrap();
}

#[test]
fn rename_moves_and_replaces_in_one_step() {
    let mut disk = disk(8192);
    let mut fs = Fs::format(&mut disk, 8192).unwrap();
    fs.create("/a", Kind::Directory).unwrap();
    fs.create("/a/sub", Kind::Directory).unwrap();
    fs.create("/b", Kind::Directory).unwrap();
    let one = fs.create("/a/one", Kind::File).unwrap();
    fs.write(one, b"first").unwrap();
    let two = fs.create("/b/two", Kind::File).unwrap();
    fs.write(two, &std::vec![2; 300 * BLOCK]).unwrap();
    let empty = fs.free() + 300;
    let cases = [
        fs.rename("/a/missing", "/b/x"),
        fs.rename("/a", "/a/sub/a"),
        fs.rename("/a/sub", "/b"),
        fs.rename("/a/one", "/b"),
        fs.rename("/a/one", "/nowhere/one"),
        fs.rename("/a/one", "/b/bad name"),
    ];
    assert_eq!(
        cases,
        [
            Err(Error::NotFound),
            Err(Error::BadName),
            Err(Error::Exists),
            Err(Error::Exists),
            Err(Error::NotFound),
            Err(Error::BadName),
        ]
    );
    fs.rename("/a/one", "/a/one").unwrap();
    fs.rename("/a/one", "/a/uno").unwrap();
    fs.rename("/a/uno", "/b/two").unwrap();
    fs.rename("/a/sub", "/b/sub").unwrap();
    let mut fs = Fs::mount(&mut disk).unwrap();
    assert_eq!(content(&mut fs, "/b/two"), b"first");
    assert_eq!(fs.lookup("/b/two").unwrap().0, one);
    assert_eq!(names(&mut fs, "/a"), []);
    assert_eq!(fs.lookup("/b/sub").unwrap().1, Kind::Directory);
    assert_eq!(fs.free(), empty);
}

#[test]
fn a_crash_while_replacing_a_large_file_keeps_one_version() {
    let (blocks, old_blocks, new_blocks) = (scaled(4096, 512), scaled(200, 20), scaled(700, 70));
    let mut base = disk(blocks);
    let mut fs = Fs::format(&mut base, blocks as u64).unwrap();
    let file = fs.create("/log", Kind::File).unwrap();
    let empty = fs.free();
    let old: Vec<u8> = (0..241).cycle().take(old_blocks * BLOCK).collect();
    let new: Vec<u8> = (0..239).cycle().take(new_blocks * BLOCK + 7).collect();
    fs.write(file, &old).unwrap();
    let mut transactions = 0;
    for budget in (0..).step_by(7) {
        let mut disk = Disk {
            blocks: base.blocks.clone(),
            broken: false,
            writes_left: Some(budget),
        };
        let done = Fs::mount(&mut disk).unwrap().write(file, &new).is_ok();
        disk.writes_left = None;
        let mut fs = Fs::mount(&mut disk).unwrap();
        let data = content(&mut fs, "/log");
        let used = empty - fs.free();
        if data == new {
            assert_eq!(used, new_blocks as u64 + 1, "budget {budget}");
            transactions += 1;
        } else {
            assert!(
                data == old && used == old_blocks as u64,
                "budget {budget} used {used}"
            );
        }
        if done {
            break;
        }
    }
    assert!(transactions >= 1);
}

/// Stores blocks that repeat one 64-bit word as that word, so a 1 GiB file fits in
/// little memory.
#[derive(Default)]
struct Sparse(std::collections::HashMap<u64, Result<u64, std::boxed::Box<[u8; BLOCK]>>>);

impl Device for &mut Sparse {
    fn read(&mut self, block: u64, data: &mut [u8; BLOCK]) -> bool {
        match self.0.get(&block) {
            None => data.fill(0),
            Some(Ok(word)) => pattern(*word, data),
            Some(Err(raw)) => *data = **raw,
        }
        true
    }

    fn write(&mut self, block: u64, data: &[u8; BLOCK]) -> bool {
        let word = u64::from_le_bytes(data[..8].try_into().unwrap());
        let stored = if data.chunks(8).all(|chunk| chunk == word.to_le_bytes()) {
            Ok(word)
        } else {
            Err(std::boxed::Box::new(*data))
        };
        self.0.insert(block, stored);
        true
    }

    fn flush(&mut self) -> bool {
        true
    }
}

fn pattern(word: u64, data: &mut [u8]) {
    for chunk in data.chunks_mut(8) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
}

#[test]
#[cfg_attr(miri, ignore = "a gibibyte of blocks takes hours under Miri")]
fn a_one_gibibyte_file_is_written_read_renamed_and_freed() {
    const SIZE: u64 = 1 << 30;
    const PART: usize = 4 << 20;
    let blocks = (SIZE / BLOCK as u64) * 9 / 8;
    let mut disk = Sparse::default();
    let mut fs = Fs::format(&mut disk, blocks).unwrap();
    fs.create("/data", Kind::Directory).unwrap();
    let file = fs.create("/data/big", Kind::File).unwrap();
    let empty = fs.free();
    let mut part = std::vec![0; PART];
    for offset in (0..SIZE).step_by(PART) {
        pattern(offset / BLOCK as u64 + 1, &mut part[..BLOCK]);
        for at in (0..PART).step_by(BLOCK) {
            let word = (offset + at as u64) / BLOCK as u64 + 1;
            pattern(word, &mut part[at..at + BLOCK]);
        }
        fs.write_at(file, offset, &part).unwrap();
    }
    let mut fs = Fs::mount(&mut disk).unwrap();
    fs.rename("/data/big", "/big").unwrap();
    let (inode, _, size) = fs.lookup("/big").unwrap();
    assert_eq!((inode, size), (file, SIZE));
    for offset in (0..SIZE).step_by(PART) {
        assert_eq!(fs.read(file, offset, &mut part).unwrap(), PART);
        for (at, block) in part.chunks(BLOCK).enumerate() {
            let word = offset / BLOCK as u64 + at as u64 + 1;
            assert!(block.chunks(8).all(|chunk| chunk == word.to_le_bytes()));
        }
    }
    assert_eq!(fs.free(), empty - SIZE / BLOCK as u64 - fs.chains(file));
    fs.write(file, b"small again").unwrap();
    let mut fs = Fs::mount(&mut disk).unwrap();
    assert_eq!(fs.free(), empty - 1);
    fs.remove("/big").unwrap();
    assert_eq!(fs.free(), empty);
}

impl<D: Device> Fs<D> {
    fn chains(&mut self, inode: u32) -> u64 {
        let mut chain = self.load(inode).unwrap().chain;
        let mut found = 0;
        while chain != 0 {
            found = u64::checked_add(found, 1).unwrap();
            chain = super::long::<0, _>(&self.chain(chain).unwrap());
        }
        found
    }
}

#[derive(Default)]
struct Paged {
    disk: Disk,
    pages: usize,
    reads: usize,
    refuse: bool,
}

impl Device for Paged {
    fn read(&mut self, block: u64, data: &mut [u8; BLOCK]) -> bool {
        self.reads = self.reads.checked_add(1).unwrap();
        (&mut self.disk).read(block, data)
    }

    fn write(&mut self, block: u64, data: &[u8; BLOCK]) -> bool {
        (&mut self.disk).write(block, data)
    }

    fn read_blocks(&mut self, block: u64, data: &mut [[u8; BLOCK]]) -> bool {
        self.pages = self.pages.checked_add(1).unwrap();
        !self.refuse && (&mut self.disk).read_blocks(block, data)
    }

    fn flush(&mut self) -> bool {
        (&mut self.disk).flush()
    }
}

#[test]
fn the_cache_reads_whole_pages_and_follows_writes() {
    let mut disk = disk(8195);
    disk.blocks[8194] = [7; BLOCK];
    Fs::format(&mut disk, 8195).unwrap();
    let mut fs = Fs::mount(Paged {
        disk,
        ..Paged::default()
    })
    .unwrap();
    let reads = fs.device.reads;
    let mut data = [0; BLOCK];
    let before = fs.device.pages;
    fs.get(8194, &mut data).unwrap();
    assert_eq!((data, fs.device.pages), ([7; BLOCK], before + 1));
    fs.get(8192, &mut data).unwrap();
    assert_eq!(fs.device.pages, before + 1);
    assert_eq!(fs.get(8195, &mut data), Err(Error::Device));
    fs.raw_put(8193, &[9; BLOCK]).unwrap();
    fs.get(8193, &mut data).unwrap();
    assert_eq!((data, fs.device.pages), ([9; BLOCK], before + 1));
    fs.device.disk.writes_left = Some(0);
    assert_eq!(fs.raw_put(8193, &[5; BLOCK]), Err(Error::Device));
    fs.get(8193, &mut data).unwrap();
    assert_eq!((data, fs.device.pages), ([9; BLOCK], before + 2));
    fs.device.disk.writes_left = None;
    fs.device.refuse = true;
    fs.raw_put(8192, &[3; BLOCK]).unwrap();
    fs.get(8192 - 8 * 64, &mut data).unwrap();
    fs.get(8192, &mut data).unwrap();
    assert_eq!((data, fs.device.reads), ([3; BLOCK], reads + 2));
    fs.device.disk.broken = true;
    assert_eq!(fs.get(8192, &mut data), Err(Error::Device));
}

#[test]
fn directory_names_hash_with_siphash_2_4_under_the_volume_key() {
    let key = [0x0706_0504_0302_0100, 0x0f0e_0d0c_0b0a_0908];
    let message: String = (0..15u8).map(char::from).collect();
    assert_eq!(super::names::hash(key, ""), 0x726f_db47_dd0e_0e31);
    assert_eq!(super::names::hash(key, &message), 0xa129_ca61_49be_45e5);
    assert_ne!(
        super::names::hash(key, "a"),
        super::names::hash([0, 0], "a")
    );
}

#[test]
fn a_keyed_volume_finds_its_names_after_a_remount() {
    let (blocks, count) = (scaled(16384, 2048), scaled(600, 60));
    let mut disk = disk(blocks);
    let key = *b"0123456789abcdef";
    let mut fs = Fs::format_with_key(&mut disk, blocks as u64, key).unwrap();
    fs.create("/d", Kind::Directory).unwrap();
    for n in 0..count {
        fs.create(&std::format!("/d/{n}"), Kind::File).unwrap();
    }
    let mut fs = Fs::mount(&mut disk).unwrap();
    for n in 0..count {
        assert!(fs.lookup(&std::format!("/d/{n}")).is_ok());
    }
    assert_eq!(names(&mut fs, "/d").len(), count);
}

#[test]
fn format_4_volumes_keep_their_unkeyed_hash() {
    let mut disk = disk(4096);
    drop(Fs::format_with_key(&mut disk, 4096, [7; 16]).unwrap());
    disk.blocks[0][7] = 4;
    disk.blocks[0][32..48].fill(0);
    let count = 120;
    {
        let mut fs = Fs::mount(&mut disk).unwrap();
        fs.create("/d", Kind::Directory).unwrap();
        for at in 0..count {
            let file = fs.create(&std::format!("/d/n{at}"), Kind::File).unwrap();
            fs.write(file, &[u8::try_from(at % 251).unwrap()]).unwrap();
        }
    }
    assert_eq!(disk.blocks[0][..8], *b"adkfs\0\0\x04");
    let mut fs = Fs::mount(&mut disk).unwrap();
    assert_eq!(names(&mut fs, "/d").len(), count);
    for at in 0..count {
        let (inode, _, size) = fs.lookup(&std::format!("/d/n{at}")).unwrap();
        let mut byte = [0];
        assert_eq!(size, 1);
        fs.read(inode, 0, &mut byte).unwrap();
        assert_eq!(byte[0], u8::try_from(at % 251).unwrap());
    }
    fs.remove("/d/n0").unwrap();
    assert_eq!(fs.lookup("/d/n0").map(drop), Err(Error::NotFound));
    drop(fs);
    assert_eq!(super::names::unkeyed("a"), 0xaf63_dc4c_8601_ec8c);
    disk.blocks[0][7] = 5;
    let mut fs = Fs::mount(&mut disk).unwrap();
    assert!((1..count).any(|at| fs.lookup(&std::format!("/d/n{at}")).is_err()));
    drop(fs);
    disk.blocks[0][7] = 3;
    assert_eq!(Fs::mount(&mut disk).map(drop), Err(Error::Corrupt));
}

const SEAL: [u8; 32] = [0x5a; 32];

fn counting() -> Vec<u8> {
    (0..3000u32).map(|at| (at % 251) as u8).collect()
}

/// A sealed volume of 1024 blocks holding `/f`, 3000 bytes that differ
/// from block to block.
fn sealed_volume() -> (Disk, u64) {
    let mut disk = disk(1024);
    let mut fs = Fs::format_sealed(&mut disk, 1024, [1; 16], SEAL).unwrap();
    let file = fs.create("/f", Kind::File).unwrap();
    fs.write(file, &counting()).unwrap();
    let block = fs.load(file).unwrap().extents[0].start;
    drop(fs);
    (disk, block)
}

fn read_f(disk: &mut Disk) -> Result<Vec<u8>, Error> {
    let mut fs = Fs::mount_sealed(disk, SEAL)?;
    let (file, _, size) = fs.lookup("/f")?;
    let mut data = std::vec![0; usize::try_from(size).unwrap()];
    fs.read(file, 0, &mut data)?;
    Ok(data)
}

#[test]
fn a_sealed_volume_keeps_its_files_and_needs_its_key() {
    let (mut disk, _) = sealed_volume();
    assert_eq!(read_f(&mut disk).unwrap(), counting());
    assert_eq!(Fs::mount(&mut disk).err(), Some(Error::Denied));
    assert_eq!(
        Fs::mount_sealed(&mut disk, [0x5b; 32]).err(),
        Some(Error::Corrupt)
    );
    let mut fs = Fs::mount_sealed(&mut disk, SEAL).unwrap();
    assert_eq!(fs.epoch(), Some(0));
    fs.set_epoch(9).unwrap();
    drop(fs);
    assert_eq!(Fs::mount_sealed(&mut disk, SEAL).unwrap().epoch(), Some(9));
}

#[test]
fn a_changed_block_fails_to_read() {
    let (mut disk, block) = sealed_volume();
    disk.blocks[usize::try_from(block).unwrap()][100] ^= 1;
    assert_eq!(read_f(&mut disk), Err(Error::Corrupt));
}

#[test]
fn a_moved_block_fails_to_read() {
    let (mut disk, block) = sealed_volume();
    let at = usize::try_from(block).unwrap();
    disk.blocks.swap(at, at + 1);
    assert_eq!(read_f(&mut disk), Err(Error::Corrupt));
}

/// Putting back the old copy of a block the last commit changed fails the
/// read when the block is on its path, and else fails it or reads the new
/// file.
fn an_older_block_or_tree_node_fails_to_read(part: usize) {
    let (mut disk, block) = sealed_volume();
    let before = disk.blocks.clone();
    let mut fs = Fs::mount_sealed(&mut disk, SEAL).unwrap();
    let (file, _, _) = fs.lookup("/f").unwrap();
    fs.write_at(file, 0, &[8; 3000]).unwrap();
    let tree = usize::try_from(fs.tree_start()).unwrap()..usize::try_from(fs.tree_end()).unwrap();
    drop(fs);
    let changed: Vec<usize> = (1..disk.blocks.len())
        .filter(|&at| disk.blocks[at] != before[at])
        .collect();
    assert!(changed.contains(&usize::try_from(block).unwrap()));
    for at in changed.into_iter().skip(part).step_by(PARTS) {
        let mut old = disk.clone();
        old.blocks[at] = before[at];
        let read = read_f(&mut old);
        assert!(
            read == Err(Error::Corrupt) || read.as_deref() == Ok(&[8; 3000][..]),
            "block {at} put back gave {read:?}"
        );
        let on_read_path = at == usize::try_from(block).unwrap() || tree.contains(&at);
        if on_read_path {
            assert_eq!(read, Err(Error::Corrupt), "block {at} put back");
        }
    }
}

#[test]
fn an_older_block_or_tree_node_fails_to_read_0() {
    an_older_block_or_tree_node_fails_to_read(0);
}

#[test]
fn an_older_block_or_tree_node_fails_to_read_1() {
    an_older_block_or_tree_node_fails_to_read(1);
}

#[test]
fn an_older_block_or_tree_node_fails_to_read_2() {
    an_older_block_or_tree_node_fails_to_read(2);
}

#[test]
fn an_older_block_or_tree_node_fails_to_read_3() {
    an_older_block_or_tree_node_fails_to_read(3);
}

#[test]
fn a_whole_older_volume_mounts_until_the_epoch_catches_it() {
    let (mut disk, _) = sealed_volume();
    let before = disk.clone();
    let mut fs = Fs::mount_sealed(&mut disk, SEAL).unwrap();
    fs.set_epoch(2).unwrap();
    drop(fs);
    let mut old = before;
    assert_eq!(Fs::mount_sealed(&mut old, SEAL).unwrap().epoch(), Some(0));
}

#[test]
fn a_volume_of_format_5_is_refused_with_a_seal_key() {
    let mut disk = disk(4096);
    let mut fs = Fs::format_with_key(&mut disk, 4096, [1; 16]).unwrap();
    fs.create("/old", Kind::File).unwrap();
    drop(fs);
    let before = disk.blocks.clone();
    assert_eq!(Fs::mount_sealed(&mut disk, SEAL).err(), Some(Error::Denied));
    assert_eq!(disk.blocks, before);
    assert!(Fs::mount(&mut disk).unwrap().lookup("/old").is_ok());
}

/// A power cut after any number of writes of a sealed commit leaves the old
/// or the new file.
fn every_crash_point_of_a_sealed_commit_leaves_the_old_or_the_new_file(part: usize) {
    let (base, _) = sealed_volume();
    let mut dry = base.clone();
    dry.writes_left = Some(usize::MAX);
    let mut fs = Fs::mount_sealed(&mut dry, SEAL).unwrap();
    let (file, _, _) = fs.lookup("/f").unwrap();
    fs.write_at(file, 0, &[8; 3000]).unwrap();
    drop(fs);
    let total = usize::MAX.checked_sub(dry.writes_left.unwrap()).unwrap();
    for budget in (0..=total).step_by(scaled(1, 5)).skip(part).step_by(PARTS) {
        let mut disk = base.clone();
        disk.writes_left = Some(budget);
        if let Ok(mut fs) = Fs::mount_sealed(&mut disk, SEAL) {
            let (file, _, _) = fs.lookup("/f").unwrap();
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the write may be cut by the power cut; only what is left on disk counts"
            )]
            let _ = fs.write_at(file, 0, &[8; 3000]);
        }
        disk.writes_left = None;
        let data = read_f(&mut disk).unwrap();
        assert!(
            data == counting() || data == [8; 3000],
            "cut after {budget} writes"
        );
    }
}

#[test]
fn every_crash_point_of_a_sealed_commit_leaves_the_old_or_the_new_file_0() {
    every_crash_point_of_a_sealed_commit_leaves_the_old_or_the_new_file(0);
}

#[test]
fn every_crash_point_of_a_sealed_commit_leaves_the_old_or_the_new_file_1() {
    every_crash_point_of_a_sealed_commit_leaves_the_old_or_the_new_file(1);
}

#[test]
fn every_crash_point_of_a_sealed_commit_leaves_the_old_or_the_new_file_2() {
    every_crash_point_of_a_sealed_commit_leaves_the_old_or_the_new_file(2);
}

#[test]
fn every_crash_point_of_a_sealed_commit_leaves_the_old_or_the_new_file_3() {
    every_crash_point_of_a_sealed_commit_leaves_the_old_or_the_new_file(3);
}

fn write_f(device: impl Device, byte: u8) {
    let mut fs = Fs::mount_sealed(device, SEAL).unwrap();
    let (file, _, _) = fs.lookup("/f").unwrap();
    #[expect(
        clippy::let_underscore_must_use,
        reason = "the write may be cut by the power cut; only what is left on disk counts"
    )]
    let _ = fs.write_at(file, 0, &[byte; 3000]);
}

/// A sealed volume whose last commit, writing `/f` full of 8s, lost power
/// just before clearing its journal.
fn uncleared_journal() -> Disk {
    let (mut disk, _) = sealed_volume();
    let mut device = LastWrite {
        disk: &mut disk,
        before: None,
    };
    write_f(&mut device, 8);
    let (block, before) = device.before.unwrap();
    disk.blocks[block] = before;
    disk
}

/// A disk that remembers what its last write replaced, so that a test can
/// take that write back as if power was lost just before it.
struct LastWrite<'a> {
    disk: &'a mut Disk,
    before: Option<(usize, [u8; BLOCK])>,
}

impl Device for &mut LastWrite<'_> {
    fn read(&mut self, block: u64, data: &mut [u8; BLOCK]) -> bool {
        (&mut *self.disk).read(block, data)
    }

    fn write(&mut self, block: u64, data: &[u8; BLOCK]) -> bool {
        let at = usize::try_from(block).unwrap();
        self.before = Some((at, self.disk.blocks[at]));
        (&mut *self.disk).write(block, data)
    }

    fn flush(&mut self) -> bool {
        (&mut *self.disk).flush()
    }
}

#[test]
fn an_older_journal_put_back_is_not_replayed() {
    let mut disk = uncleared_journal();
    let journal: Vec<[u8; BLOCK]> = disk.blocks[1..129].to_vec();
    assert_eq!(read_f(&mut disk).unwrap(), [8; 3000]);
    write_f(&mut disk, 9);
    disk.blocks[1..129].copy_from_slice(&journal);
    assert_eq!(read_f(&mut disk).unwrap(), [9; 3000]);
}

#[test]
fn a_replayed_mount_takes_its_name_key_from_the_genuine_superblock() {
    let mut disk = uncleared_journal();
    let genuine = Fs::mount_sealed(&mut disk.clone(), SEAL).unwrap().key;
    disk.blocks[0][32..48].fill(0xee);
    let fs = Fs::mount_sealed(&mut disk, SEAL).unwrap();
    assert!(fs.recovered());
    assert_eq!(fs.key, genuine);
}

/// Changes the journal of `disk`, its descriptor and the slots behind it,
/// and signs it again with the checksum a commit would write.
fn rewrite_journal(
    disk: &mut Disk,
    change: impl FnOnce(&mut [u8; super::DESCRIPTOR], &mut [[u8; BLOCK]]),
) {
    let (parts, slots) =
        disk.blocks[1..].split_at_mut(usize::try_from(super::DESCRIPTORS).unwrap());
    let mut descriptor: [u8; super::DESCRIPTOR] = parts.concat().try_into().unwrap();
    change(&mut descriptor, slots);
    descriptor[20..24].fill(0);
    let count = super::word::<16, _>(&descriptor) as usize;
    let sum = super::journal::checksum(&descriptor, slots[..count].iter());
    descriptor[20..24].copy_from_slice(&sum.to_le_bytes());
    parts.copy_from_slice(descriptor.as_chunks().0);
}

#[test]
fn a_journal_with_a_second_superblock_is_not_replayed() {
    let mut disk = uncleared_journal();
    rewrite_journal(&mut disk, |descriptor, slots| {
        let count = super::word::<16, _>(descriptor) as usize;
        let at = super::DESCRIPTOR_HEADER + 8 * count;
        descriptor[at..at + 8].fill(0);
        descriptor[16..20].copy_from_slice(&u32::try_from(count + 1).unwrap().to_le_bytes());
        slots[count] = [0x77; BLOCK];
    });
    let fs = Fs::mount_sealed(&mut disk, SEAL).unwrap();
    assert!(!fs.recovered());
    drop(fs);
    assert_ne!(disk.blocks[0], [0x77; BLOCK]);
}

/// Checking a block reads its leaf, which can take the block's cache line;
/// the cache must still hold the tree nodes the disk holds. Data never
/// written reads as zeros whatever the disk holds, so only tree nodes are
/// compared.
#[test]
fn checking_a_block_keeps_the_cache_true_to_the_disk() {
    let mut disk = disk(2048);
    let content: Vec<u8> = (0..4000u32).map(|at| (at % 253) as u8).collect();
    let mut fs = Fs::format_sealed(&mut disk, 2048, [1; 16], SEAL).unwrap();
    let file = fs.create("/f", Kind::File).unwrap();
    let shares_a_line_with_its_leaf = 824;
    fs.cursor = shares_a_line_with_its_leaf;
    fs.write(file, &content).unwrap();
    assert_eq!(
        fs.load(file).unwrap().extents[0].start,
        shares_a_line_with_its_leaf
    );
    drop(fs);
    let mut fs = Fs::mount_sealed(&mut disk, SEAL).unwrap();
    for _ in 0..2 {
        let mut data = std::vec![0; content.len()];
        fs.read(file, 0, &mut data).unwrap();
        assert_eq!(data, content);
    }
    let line = |block: u64| block / 8 % 64;
    let leaves = fs.tree_start();
    let block = (fs.data_start()..2048)
        .find(|&block| line(block) == line(leaves + block / 32))
        .unwrap();
    fs.seal.as_mut().unwrap().forget();
    fs.cache[usize::try_from(line(block)).unwrap()].first = u64::MAX;
    let mut data = [0; BLOCK];
    fs.get(block, &mut data).unwrap();
    let tree = usize::try_from(fs.tree_start()).unwrap()..usize::try_from(fs.tree_end()).unwrap();
    for page in fs.cache.iter().filter(|page| page.first != u64::MAX) {
        let first = usize::try_from(page.first).unwrap();
        for (at, block) in page.blocks.iter().enumerate() {
            if !tree.contains(&(first + at)) {
                continue;
            }
            assert!(
                *block == fs.device.blocks[first + at],
                "block {}",
                first + at
            );
        }
    }
}

/// The last line of a volume whose size is not a multiple of eight holds
/// fewer blocks than the line before it in the same slot; the blocks that
/// line left behind are never served, before or after a write past the end.
#[test]
fn the_short_last_line_serves_only_blocks_of_the_volume() {
    let blocks = 4093;
    let mut disk = disk(4101);
    for (at, block) in disk.blocks.iter_mut().enumerate() {
        block[..8].copy_from_slice(&u64::try_from(at).unwrap().to_le_bytes());
    }
    let mut fs = Fs::new(&mut disk, blocks, 4, 1, None);
    let last = blocks / 8 * 8;
    let mut data = [0; BLOCK];
    fs.blocks = last + 8;
    fs.raw_get(last - 8 * 64, &mut data).unwrap();
    fs.blocks = blocks;
    for _ in 0..2 {
        for block in last..blocks {
            assert_eq!(fs.raw_get(block, &mut data), Ok(true));
            assert_eq!(data, fs.device.blocks[usize::try_from(block).unwrap()]);
        }
        for block in blocks..last + 8 {
            assert_eq!(fs.raw_get(block, &mut data), Err(Error::Device));
        }
        assert!(fs.device_write(blocks, &[1; BLOCK]));
    }
}

#[test]
fn a_sealed_volume_too_small_for_its_tree_is_refused() {
    let mut disk = disk(96);
    assert_eq!(
        Fs::format_sealed(&mut disk, 96, [1; 16], SEAL).err(),
        Some(Error::Full)
    );
}

#[test]
fn a_damaged_geometry_stops_replay_before_it_writes() {
    let mut disk = uncleared_journal();
    disk.blocks[0][20] ^= 1;
    let before = disk.blocks.clone();
    assert_eq!(
        Fs::mount_sealed(&mut disk, SEAL).err(),
        Some(Error::Corrupt)
    );
    assert_eq!(disk.blocks, before);
}

#[test]
fn a_commit_refused_by_a_damaged_tree_leaves_no_trace_in_reads() {
    let (mut disk, block) = sealed_volume();
    let mut fs = Fs::mount_sealed(&mut disk, SEAL).unwrap();
    let (file, _, _) = fs.lookup("/f").unwrap();
    let leaf = usize::try_from(fs.tree_start() + block / 32).unwrap();
    fs.device.blocks[leaf][0] ^= 1;
    fs.seal.as_mut().unwrap().forget();
    for page in &mut fs.cache {
        page.first = u64::MAX;
    }
    assert!(fs.write_at(file, 0, &[8; BLOCK]).is_err());
    let mut data = [0; BLOCK];
    assert!(fs.read(file, 0, &mut data).is_err() || data != [8; BLOCK]);
}

fn directory_with(names: &[String]) -> (Disk, u32) {
    let mut disk = disk(scaled(4096, 1024));
    let blocks = disk.blocks.len() as u64;
    let mut fs = Fs::format(&mut disk, blocks).unwrap();
    let directory = fs.create("/dir", Kind::Directory).unwrap();
    for name in names {
        fs.create(&std::format!("/dir/{name}"), Kind::File).unwrap();
    }
    (disk, directory)
}

fn listed_names(disk: Disk) -> Result<Vec<String>, Error> {
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut disk = disk;
        let mut fs = Fs::mount(&mut disk).unwrap();
        let (directory, _, _) = fs.lookup("/dir").unwrap();
        let mut found = Vec::new();
        let listed = fs.list(directory, |entry| found.push(String::from(entry.name)));
        found.sort();
        sender.send(listed.map(|()| found)).unwrap();
    });
    receiver
        .recv_timeout(std::time::Duration::from_secs(30))
        .expect("listing finishes")
}

#[test]
fn a_directory_claiming_a_huge_size_lists_quickly() {
    let names = [String::from("a"), String::from("b")];
    let (mut disk, directory) = directory_with(&names);
    let fs = Fs::mount(&mut disk).unwrap();
    let block = usize::try_from(fs.inode_block(directory)).unwrap();
    let size = (directory % super::INODES_PER_BLOCK) as usize * super::INODE + 8;
    fs.device.blocks[block][size..size + 8].copy_from_slice(&MAX_FILE.to_le_bytes());
    assert_eq!(listed_names(disk), Ok(names.to_vec()));
}

#[test]
fn a_directory_mapping_a_block_twice_is_corrupt() {
    let names: Vec<String> = (0..8)
        .map(|at| std::format!("{at}{}", "n".repeat(200)))
        .collect();
    let (mut disk, directory) = directory_with(&names);
    let mut fs = Fs::mount(&mut disk).unwrap();
    let mut node = fs.load(directory).unwrap();
    assert_eq!(node.extents[1].len, 0);
    node.extents[1] = node.extents[0];
    fs.transaction(|fs| fs.store(directory, &mut node)).unwrap();
    assert_eq!(listed_names(disk), Err(Error::Corrupt));
}

/// An inner node whose 16 children are the blocks from `first` on.
fn inner(first: u32) -> [u8; BLOCK] {
    let mut node = [0; BLOCK];
    node[0] = super::INNER;
    let children = node[super::NODE_HEADER..].as_chunks_mut().0;
    for (slot, child) in children.iter_mut().zip(first..).take(super::FANOUT) {
        *slot = child.to_le_bytes();
    }
    node
}

/// A directory whose trie fills four levels, 69,905 nodes, each block mapped by
/// its own extent, as on a fragmented disk, so its extents need 2,913 chain blocks.
#[test]
#[cfg_attr(miri, ignore = "seventy thousand nodes take hours under Miri")]
fn a_directory_of_many_extents_lists_in_linear_time() {
    let inner_nodes = 1 + 16 + 256 + 4096;
    let nodes = inner_nodes + 65536;
    let chains = (nodes - super::INLINE).div_ceil(super::PER_CHAIN);
    let mut disk = disk(nodes + chains + 4096);
    let blocks = disk.blocks.len() as u64;
    let mut fs = Fs::format(&mut disk, blocks).unwrap();
    let directory = fs.create("/dir", Kind::Directory).unwrap();
    let base = fs.data_start() + 1024;
    let extent = |index: usize| super::Extent {
        logical: index as u64,
        start: base + index as u64,
        len: 1,
    };
    for index in 0..nodes {
        fs.device.blocks[usize::try_from(base).unwrap() + index] = if index < inner_nodes {
            inner(u32::try_from(16 * index + 1).unwrap())
        } else {
            super::names::leaf(&[]).unwrap()
        };
    }
    let mut node = fs.load(directory).unwrap();
    node.size = (nodes * BLOCK) as u64;
    node.extents = core::array::from_fn(extent);
    let mut chain = 0_u64;
    for (at, run) in (super::INLINE..nodes)
        .collect::<Vec<_>>()
        .chunks(super::PER_CHAIN)
        .enumerate()
    {
        let mut data = [0; BLOCK];
        data[..8].copy_from_slice(&chain.to_le_bytes());
        super::set_count(&mut data, run.len());
        for (slot, &index) in run.iter().enumerate() {
            data[super::CHAIN_HEADER + slot * super::EXTENT..][..super::EXTENT]
                .copy_from_slice(&extent(index).bytes());
        }
        chain = base + (nodes + at) as u64;
        fs.device.blocks[usize::try_from(chain).unwrap()] = data;
    }
    node.chain = chain;
    fs.transaction(|fs| fs.store(directory, &mut node)).unwrap();
    assert_eq!(listed_names(disk), Ok(Vec::new()));
}

/// A disk that reads zeros past the blocks it stores, up to `.1`, as a thin disk does.
struct Thin(Disk, u64);

impl Device for &mut Thin {
    fn read(&mut self, block: u64, data: &mut [u8; BLOCK]) -> bool {
        let stored = (&mut self.0).read(block, data);
        if !stored && block < self.1 {
            data.fill(0);
        }
        block < self.1
    }

    fn write(&mut self, block: u64, data: &[u8; BLOCK]) -> bool {
        (&mut self.0).write(block, data)
    }

    fn flush(&mut self) -> bool {
        true
    }
}

/// A volume of 2^28 blocks (2^20 under Miri) whose root maps its blocks through one chain block
/// that names itself as the next, stored up to that block.
fn looping_chain() -> Thin {
    looping_chain_of(Kind::Directory as u8)
}

/// [`looping_chain`] with a root of `kind`, which is the head of the orphan list
/// when it is an orphan.
fn looping_chain_of(kind: u8) -> Thin {
    let claimed = scaled(1 << 28, 1 << 20) as u64;
    let journal = super::DESCRIPTORS + super::MIN_TRANSACTION;
    let inodes = super::JOURNAL_START
        .checked_add(journal)
        .and_then(|end| end.checked_add(claimed.div_ceil(super::BITS)))
        .unwrap();
    let chain = inodes.checked_add(1).unwrap();
    let mut disk = disk(usize::try_from(chain).unwrap().checked_add(1).unwrap());
    disk.blocks.fill([0; BLOCK]);
    let first = &mut disk.blocks[0];
    first[..8].copy_from_slice(&super::MAGIC);
    first[8..16].copy_from_slice(&claimed.to_le_bytes());
    first[16..20].copy_from_slice(&super::INODES_PER_BLOCK.to_le_bytes());
    first[20..28].copy_from_slice(&journal.to_le_bytes());
    let root = &mut disk.blocks[usize::try_from(inodes).unwrap()];
    root[0] = kind;
    root[8..16].copy_from_slice(&(BLOCK as u64).to_le_bytes());
    root[16..24].copy_from_slice(&chain.to_le_bytes());
    let mut looped = [0; BLOCK];
    looped[..8].copy_from_slice(&chain.to_le_bytes());
    super::set_count(&mut looped, 1);
    let extent = super::Extent {
        logical: 1,
        start: chain,
        len: 1,
    };
    looped[super::CHAIN_HEADER..][..super::EXTENT].copy_from_slice(&extent.bytes());
    disk.blocks[usize::try_from(chain).unwrap()] = looped;
    if kind == super::ORPHAN {
        super::superblock::set_orphans(&mut disk.blocks[0], super::ROOT + 1);
    }
    Thin(disk, claimed)
}

#[test]
fn a_volume_claiming_more_blocks_than_its_disk_is_corrupt() {
    let Thin(mut disk, _) = looping_chain();
    assert!(matches!(Fs::mount(&mut disk), Err(Error::Corrupt)));
}

#[test]
fn a_chain_that_loops_is_corrupt_at_once() {
    for operation in ["find", "list"] {
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut disk = looping_chain();
            let mut fs = Fs::mount(&mut disk).unwrap();
            let result = if operation == "find" {
                fs.lookup("/x").map(|_| ())
            } else {
                fs.list(super::ROOT, |_| ())
            };
            sender.send(result).unwrap();
        });
        let result = receiver.recv_timeout(std::time::Duration::from_secs(10));
        assert_eq!(result, Ok(Err(Error::Corrupt)), "{operation}");
    }
}

/// A volume whose `/f` held 8s at epoch 0, with the journal of that commit
/// kept aside, then 9s at epoch 1, as after the next boot.
fn rolled_forward() -> (Disk, Vec<[u8; BLOCK]>) {
    let mut disk = uncleared_journal();
    let journal = disk.blocks[1..129].to_vec();
    let mut fs = Fs::mount_sealed(&mut disk, SEAL).unwrap();
    fs.set_epoch(1).unwrap();
    drop(fs);
    write_f(&mut disk, 9);
    assert_eq!(
        replayed_epoch_f(&mut disk),
        (false, Some(1), [9; 3000].to_vec())
    );
    (disk, journal)
}

/// Whether the mount replayed the journal, the epoch it reads and `/f`.
fn replayed_epoch_f(disk: &mut Disk) -> (bool, Option<u64>, Vec<u8>) {
    let recovered = Fs::mount_sealed(&mut disk.clone(), SEAL)
        .unwrap()
        .recovered();
    let epoch = Fs::mount_sealed(&mut disk.clone(), SEAL).unwrap().epoch();
    (recovered, epoch, read_f(disk).unwrap())
}

#[test]
fn an_older_journal_behind_a_damaged_superblock_brings_back_its_epoch() {
    let (mut disk, journal) = rolled_forward();
    disk.blocks[1..129].copy_from_slice(&journal);
    disk.blocks[0][100] ^= 1;
    assert_eq!(
        replayed_epoch_f(&mut disk),
        (true, Some(0), [8; 3000].to_vec())
    );
}

#[test]
fn an_older_journal_copied_home_by_hand_brings_back_its_epoch() {
    let (mut disk, journal) = rolled_forward();
    let mut descriptor = [0; super::DESCRIPTOR];
    for (part, block) in descriptor
        .as_chunks_mut::<BLOCK>()
        .0
        .iter_mut()
        .zip(&journal)
    {
        part.copy_from_slice(block);
    }
    let copies = usize::try_from(super::DESCRIPTORS).unwrap();
    let count = super::word::<16, _>(&descriptor) as usize;
    for (index, home) in super::journal::homes(&descriptor)[..count]
        .iter()
        .enumerate()
    {
        let home = u64::from_le_bytes(*home);
        disk.blocks[usize::try_from(home).unwrap()] = journal[copies + index];
    }
    assert_eq!(
        replayed_epoch_f(&mut disk),
        (false, Some(0), [8; 3000].to_vec())
    );
}

#[test]
fn a_damaged_superblock_and_journal_stop_the_mount_before_it_writes() {
    let mut disk = uncleared_journal();
    let data = 1 + usize::try_from(super::DESCRIPTORS).unwrap();
    disk.blocks[data + 1][7] ^= 1;
    disk.blocks[0][100] ^= 1;
    let before = disk.blocks.clone();
    assert_eq!(
        Fs::mount_sealed(&mut disk, SEAL).err(),
        Some(Error::Corrupt)
    );
    assert_eq!(disk.blocks, before);
}

#[test]
fn a_leaf_holding_a_name_that_could_not_be_created_is_corrupt() {
    let leaf_of = |name: &[u8]| {
        let mut entry = std::vec![0, 0, 0, 0, u8::try_from(name.len()).unwrap()];
        entry.extend_from_slice(name);
        super::names::leaf(&[entry]).unwrap()
    };
    assert_eq!(
        super::names::entries(&leaf_of(b"ok")).unwrap()[0].name,
        "ok"
    );
    let bad: [&[u8]; 8] = [
        b"",
        b"a b",
        b"x\nname=y",
        b"\x1b[2J",
        b".",
        b"..",
        b"a/b",
        b"\xff",
    ];
    for name in bad {
        assert_eq!(
            super::names::entries(&leaf_of(name)).map(drop),
            Err(Error::Corrupt),
            "{}",
            name.escape_ascii()
        );
    }
}

#[test]
fn an_orphan_whose_chain_loops_is_corrupt_at_mount() {
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut disk = looping_chain_of(super::ORPHAN);
        sender.send(Fs::mount(&mut disk).map(drop)).unwrap();
    });
    let result = receiver.recv_timeout(std::time::Duration::from_secs(10));
    assert_eq!(result, Ok(Err(Error::Corrupt)));
}

#[test]
fn journal_checksum_is_the_crc32_of_the_descriptor_then_the_blocks() {
    let descriptor: Vec<u8> = (0..=255u8)
        .cycle()
        .step_by(7)
        .take(super::DESCRIPTOR)
        .collect();
    let mut block = [0x77; BLOCK];
    for (byte, value) in block[256..].iter_mut().zip(0..=255u8) {
        *byte = value;
    }
    assert_eq!(
        super::journal::checksum(&descriptor, [&[0x77; BLOCK], &block].into_iter()),
        0x975d_76cc
    );
}

/// A disk that fails one write or flush, the `fail`-th of them from now,
/// and no other: an error the disk does not repeat.
struct Flaky {
    disk: Disk,
    fail: usize,
}

impl Flaky {
    /// Whether this write or flush is the one that fails.
    fn fails(&mut self) -> bool {
        let failing = self.fail == 0;
        self.fail = self.fail.wrapping_sub(1);
        failing
    }
}

impl Device for &mut Flaky {
    fn read(&mut self, block: u64, data: &mut [u8; BLOCK]) -> bool {
        (&mut self.disk).read(block, data)
    }

    fn write(&mut self, block: u64, data: &[u8; BLOCK]) -> bool {
        !self.fails() && (&mut self.disk).write(block, data)
    }

    fn flush(&mut self) -> bool {
        !self.fails() && (&mut self.disk).flush()
    }
}

fn mount_flaky(flaky: &mut Flaky, sealed: bool) -> Result<Fs<&mut Flaky>, Error> {
    if sealed {
        Fs::mount_sealed(flaky, SEAL)
    } else {
        Fs::mount(flaky)
    }
}

fn read_all(fs: &mut Fs<&mut Flaky>, path: &str) -> Result<Vec<u8>, Error> {
    let (file, _, size) = fs.lookup(path)?;
    let mut data = std::vec![0; usize::try_from(size).unwrap()];
    fs.read(file, 0, &mut data)?;
    Ok(data)
}

/// The steps between the failures each part of the sweep tries under Miri:
/// one failure for each of the `PARTS` parts, as a commit makes 29 writes
/// and flushes on a sealed volume and 21 on a plain one.
const fn miri_stride(sealed: bool) -> usize {
    if sealed { 8 } else { 5 }
}

/// A write or flush error the disk does not repeat, at any step of a commit, fails
/// that commit alone: the volume then reads the old or the new file, never
/// damage, takes the next write, and mounts again as the session left it.
fn one_failed_write_or_flush_of_a_commit_costs_only_that_commit(sealed: bool, part: usize) {
    let mut base = disk(1024);
    let mut fs = if sealed {
        Fs::format_sealed(&mut base, 1024, [1; 16], SEAL).unwrap()
    } else {
        Fs::format_with_key(&mut base, 1024, [1; 16]).unwrap()
    };
    let file = fs.create("/f", Kind::File).unwrap();
    fs.write(file, &counting()).unwrap();
    drop(fs);
    let mut failed_one = false;
    for fail in (0..)
        .step_by(scaled(1, miri_stride(sealed)))
        .skip(part)
        .step_by(PARTS)
    {
        assert!(fail < 1000, "sealed={sealed}: no step of the commit fails");
        let mut flaky = Flaky {
            disk: base.clone(),
            fail,
        };
        let mut fs = mount_flaky(&mut flaky, sealed).unwrap();
        let (file, _, _) = fs.lookup("/f").unwrap();
        if fs.write_at(file, 0, &[8; 3000]).is_ok() {
            assert!(fail > 10, "sealed={sealed}: only {fail} writes");
            assert!(failed_one, "sealed={sealed} part={part}: no step failed");
            break;
        }
        failed_one = true;
        let seen = read_all(&mut fs, "/f");
        assert!(
            seen.as_deref() == Ok(&counting()[..]) || seen.as_deref() == Ok(&[8; 3000][..]),
            "sealed={sealed} fail={fail}: /f read {:?}",
            seen.map(|data| data.len())
        );
        fs.write_at(file, 0, &[9; 3000])
            .unwrap_or_else(|error| panic!("sealed={sealed} fail={fail}: {error:?}"));
        assert_eq!(read_all(&mut fs, "/f").unwrap(), [9; 3000]);
        drop(fs);
        let mut fs = mount_flaky(&mut flaky, sealed).unwrap();
        assert_eq!(read_all(&mut fs, "/f").unwrap(), [9; 3000], "fail={fail}");
    }
}

#[test]
fn one_failed_write_or_flush_of_a_commit_costs_only_that_commit_unsealed_0() {
    one_failed_write_or_flush_of_a_commit_costs_only_that_commit(false, 0);
}

#[test]
fn one_failed_write_or_flush_of_a_commit_costs_only_that_commit_unsealed_1() {
    one_failed_write_or_flush_of_a_commit_costs_only_that_commit(false, 1);
}

#[test]
fn one_failed_write_or_flush_of_a_commit_costs_only_that_commit_unsealed_2() {
    one_failed_write_or_flush_of_a_commit_costs_only_that_commit(false, 2);
}

#[test]
fn one_failed_write_or_flush_of_a_commit_costs_only_that_commit_unsealed_3() {
    one_failed_write_or_flush_of_a_commit_costs_only_that_commit(false, 3);
}

#[test]
fn one_failed_write_or_flush_of_a_commit_costs_only_that_commit_sealed_0() {
    one_failed_write_or_flush_of_a_commit_costs_only_that_commit(true, 0);
}

#[test]
fn one_failed_write_or_flush_of_a_commit_costs_only_that_commit_sealed_1() {
    one_failed_write_or_flush_of_a_commit_costs_only_that_commit(true, 1);
}

#[test]
fn one_failed_write_or_flush_of_a_commit_costs_only_that_commit_sealed_2() {
    one_failed_write_or_flush_of_a_commit_costs_only_that_commit(true, 2);
}

#[test]
fn one_failed_write_or_flush_of_a_commit_costs_only_that_commit_sealed_3() {
    one_failed_write_or_flush_of_a_commit_costs_only_that_commit(true, 3);
}

/// A device that, when the next write fails, starts serving `old`, an
/// image of the same volume from before.
struct Rollback {
    disk: Disk,
    old: Option<Disk>,
    fail_next: bool,
}

impl Device for &mut Rollback {
    fn read(&mut self, block: u64, data: &mut [u8; BLOCK]) -> bool {
        (&mut self.disk).read(block, data)
    }

    fn write(&mut self, block: u64, data: &[u8; BLOCK]) -> bool {
        if core::mem::take(&mut self.fail_next) {
            if let Some(old) = self.old.take() {
                self.disk = old;
            }
            return false;
        }
        (&mut self.disk).write(block, data)
    }

    fn flush(&mut self) -> bool {
        (&mut self.disk).flush()
    }
}

/// A device that fails a write and then serves an older image of the
/// sealed volume, from an earlier epoch, does not roll the mounted volume
/// back: the recovery refuses it, and reads fail until the next mount.
#[test]
fn a_failed_write_cannot_roll_a_sealed_volume_back() {
    let mut base = disk(1024);
    let mut fs = Fs::format_sealed(&mut base, 1024, [1; 16], SEAL).unwrap();
    fs.set_epoch(1).unwrap();
    let file = fs.create("/f", Kind::File).unwrap();
    fs.write(file, b"old secret").unwrap();
    drop(fs);
    let old = base.clone();
    let mut fs = Fs::mount_sealed(&mut base, SEAL).unwrap();
    fs.set_epoch(7).unwrap();
    fs.write_at(file, 0, b"new secret").unwrap();
    drop(fs);
    let mut device = Rollback {
        disk: base,
        old: Some(old),
        fail_next: false,
    };
    let mut fs = Fs::mount_sealed(&mut device, SEAL).unwrap();
    fs.device_mut().fail_next = true;
    assert_eq!(fs.write_at(file, 0, b"x"), Err(Error::Device));
    assert_eq!(fs.lookup("/f").err(), Some(Error::Corrupt));
    assert_eq!(fs.epoch(), Some(7));
}

/// A disk that takes `takes` more writes and flushes and then refuses them
/// all until it is told otherwise, and counts those it refused; it refuses
/// reads while `unreadable`.
struct Refusing {
    disk: Disk,
    unreadable: bool,
    takes: usize,
    refused: usize,
}

impl Refusing {
    fn refuses(&mut self) -> bool {
        let Some(left) = self.takes.checked_sub(1) else {
            self.refused = self.refused.checked_add(1).unwrap();
            return true;
        };
        self.takes = left;
        false
    }
}

impl Device for &mut Refusing {
    fn read(&mut self, block: u64, data: &mut [u8; BLOCK]) -> bool {
        !self.unreadable && (&mut self.disk).read(block, data)
    }

    fn write(&mut self, block: u64, data: &[u8; BLOCK]) -> bool {
        !self.refuses() && (&mut self.disk).write(block, data)
    }

    fn flush(&mut self) -> bool {
        !self.refuses() && (&mut self.disk).flush()
    }
}

/// What `/f` holds, or `None` when there is no such file.
fn read_f_now(fs: &mut Fs<&mut Refusing>) -> Option<Vec<u8>> {
    let (file, _, size) = match fs.lookup("/f") {
        Ok(found) => found,
        Err(error) => {
            assert_eq!(error, Error::NotFound);
            return None;
        }
    };
    let mut data = std::vec![0; usize::try_from(size).unwrap()];
    fs.read(file, 0, &mut data).unwrap();
    Some(data)
}

fn mount_as<D: Device>(disk: D, sealed: bool) -> Result<Fs<D>, Error> {
    if sealed {
        Fs::mount_sealed(disk, SEAL)
    } else {
        Fs::mount(disk)
    }
}

/// A disk that from any step of `change` on refuses writes and flushes
/// leaves the volume read only: `/f` reads as before the change or as
/// after it, reads write nothing, and every change answers `Device`. Once
/// the disk takes writes again so does the volume, and it mounts as the
/// session left it.
fn a_disk_that_refuses_writes_leaves_the_volume_read_only(
    sealed: bool,
    after: Option<&[u8]>,
    change: fn(&mut Fs<&mut Refusing>) -> Result<(), Error>,
) {
    let mut base = disk(1024);
    let mut fs = if sealed {
        Fs::format_sealed(&mut base, 1024, [1; 16], SEAL).unwrap()
    } else {
        Fs::format_with_key(&mut base, 1024, [1; 16]).unwrap()
    };
    let file = fs.create("/f", Kind::File).unwrap();
    fs.write(file, &counting()).unwrap();
    drop(fs);
    let (mut old, mut new) = (false, false);
    for takes in (0..).step_by(scaled(1, 7)) {
        assert!(takes < 1000, "sealed={sealed}: the change never ends");
        let mut refusing = Refusing {
            disk: base.clone(),
            takes,
            refused: 0,
            unreadable: false,
        };
        let mut fs = mount_as(&mut refusing, sealed).unwrap();
        if change(&mut fs).is_ok() {
            break;
        }
        let seen = read_f_now(&mut fs);
        if seen.as_deref() == Some(&counting()[..]) {
            old = true;
        } else {
            assert_eq!(seen.as_deref(), after, "sealed={sealed} takes={takes}");
            new = true;
        }
        let refused = fs.device_mut().refused;
        assert_eq!(read_f_now(&mut fs), seen);
        assert_eq!(fs.device_mut().refused, refused, "a read wrote");
        for _ in 0..2 {
            assert_eq!(fs.create("/g", Kind::File), Err(Error::Device));
            assert_eq!(read_f_now(&mut fs), seen);
        }
        fs.device_mut().takes = usize::MAX;
        fs.create("/g", Kind::File).unwrap();
        assert_eq!(read_f_now(&mut fs), seen);
        assert_eq!(fs.orphans(), Ok(0));
        drop(fs);
        let mut fs = mount_as(&mut refusing, sealed).unwrap();
        assert!(!fs.recovered(), "the journal was left behind");
        assert_eq!(read_f_now(&mut fs), seen);
        assert!(fs.lookup("/g").is_ok());
    }
    assert!(old && new, "sealed={sealed}: old={old} new={new}");
}

#[test]
fn a_disk_that_refuses_writes_during_a_write_leaves_the_volume_read_only() {
    for &sealed in KINDS {
        a_disk_that_refuses_writes_leaves_the_volume_read_only(sealed, Some(&[8; 3000]), |fs| {
            let (file, _, _) = fs.lookup("/f")?;
            fs.write_at(file, 0, &[8; 3000]).map(drop)
        });
    }
}

#[test]
fn a_disk_that_refuses_writes_during_a_removal_leaves_the_volume_read_only() {
    for &sealed in KINDS {
        a_disk_that_refuses_writes_leaves_the_volume_read_only(sealed, None, |fs| fs.remove("/f"));
    }
}

/// A disk that stopped taking writes just as the removal of `/f` landed in
/// the journal, so that the volume owes the removal of its orphan too: a
/// file of many extents is unlinked first and freed by later commits.
fn owing_an_orphan(sealed: bool) -> Refusing {
    let mut base = disk(1024);
    let mut fs = if sealed {
        Fs::format_sealed(&mut base, 1024, [1; 16], SEAL).unwrap()
    } else {
        Fs::format_with_key(&mut base, 1024, [1; 16]).unwrap()
    };
    let file = fs.create("/f", Kind::File).unwrap();
    for at in 0..=super::INLINE as u64 {
        fs.write_at(file, at.strict_mul(BLOCK as u64).strict_mul(2), b"x")
            .unwrap();
    }
    drop(fs);
    (0..40)
        .map(|takes| Refusing {
            disk: base.clone(),
            takes,
            refused: 0,
            unreadable: false,
        })
        .find(|refusing| {
            let mut tried = Refusing {
                disk: base.clone(),
                ..*refusing
            };
            let mut fs = mount_as(&mut tried, sealed).unwrap();
            fs.remove("/f").is_err() && fs.lookup("/f").is_err() && fs.orphans() != Ok(0)
        })
        .expect("a removal that leaves an orphan")
}

/// When the disk cannot be read as a change removes the orphan, the next
/// change does.
#[test]
fn an_orphan_that_could_not_be_removed_is_by_the_next_change() {
    let mut refusing = owing_an_orphan(false);
    let mut fs = mount_as(&mut refusing, false).unwrap();
    assert_eq!(fs.remove("/f"), Err(Error::Device));
    assert_eq!(fs.lookup("/f").err(), Some(Error::NotFound));
    fs.device_mut().takes = usize::MAX;
    fs.device_mut().unreadable = true;
    assert_eq!(fs.create("/g", Kind::File), Err(Error::Device));
    fs.device_mut().unreadable = false;
    fs.create("/g", Kind::File).unwrap();
    assert_eq!(fs.orphans(), Ok(0));
}

/// When the disk refuses writes again at any step of the change that
/// removes the orphan, the volume recovers again before it changes.
#[test]
fn a_removal_of_an_orphan_that_fails_is_recovered() {
    for &sealed in KINDS {
        let owing = owing_an_orphan(sealed);
        for takes in (0..).step_by(scaled(1, 7)) {
            let mut refusing = Refusing {
                disk: owing.disk.clone(),
                ..owing
            };
            let mut fs = mount_as(&mut refusing, sealed).unwrap();
            assert_eq!(fs.remove("/f"), Err(Error::Device));
            assert_eq!(fs.lookup("/f").err(), Some(Error::NotFound));
            fs.device_mut().takes = takes;
            let made = fs.create("/g", Kind::File).is_ok();
            fs.device_mut().takes = usize::MAX;
            fs.create("/h", Kind::File).unwrap();
            assert_eq!(fs.orphans(), Ok(0), "sealed={sealed} takes={takes}");
            drop(fs);
            let mut fs = mount_as(&mut refusing, sealed).unwrap();
            assert!(fs.lookup("/h").is_ok(), "sealed={sealed} takes={takes}");
            if made {
                break;
            }
        }
    }
}

/// A plain journal that no commit wrote, as its blocks are out of order or
/// one is there twice, is not replayed.
#[test]
fn a_plain_journal_out_of_order_is_not_replayed() {
    let mut base = disk(1024);
    drop(Fs::format_with_key(&mut base, 1024, [1; 16]).unwrap());
    let mut device = LastWrite {
        disk: &mut base,
        before: None,
    };
    let mut fs = Fs::mount(&mut device).unwrap();
    fs.create("/f", Kind::File).unwrap();
    drop(fs);
    let (block, before) = device.before.unwrap();
    base.blocks[block] = before;
    let replays = |change: fn(&mut [[u8; 8]], &mut [[u8; BLOCK]])| {
        let mut disk = base.clone();
        rewrite_journal(&mut disk, |descriptor, slots| {
            change(
                descriptor[super::DESCRIPTOR_HEADER..].as_chunks_mut().0,
                slots,
            );
        });
        Fs::mount(&mut disk).unwrap().recovered()
    };
    assert!(replays(|_, _| {}));
    assert!(!replays(|homes, slots| {
        homes.swap(0, 1);
        slots.swap(0, 1);
    }));
    assert!(!replays(|homes, slots| {
        homes[1] = homes[0];
        slots[1] = slots[0];
    }));
}

/// A volume whose journal holds a commit the disk will not take home does
/// not mount.
#[test]
fn a_disk_that_refuses_the_replay_does_not_mount() {
    let mut refusing = Refusing {
        disk: uncleared_journal(),
        takes: 0,
        refused: 0,
        unreadable: false,
    };
    let mounted = mount_as(&mut refusing, true).map(drop);
    assert_eq!(mounted, Err(Error::Device));
    refusing.takes = usize::MAX;
    assert!(mount_as(&mut refusing, true).unwrap().recovered());
}

/// A device that, after a failed write, serves an older image of a sealed
/// volume whose superblock is damaged but whose journal still holds an
/// older genuine commit: the replay would install that older superblock,
/// and the recovery refuses it and writes none of it home.
#[test]
fn a_failed_write_cannot_replay_an_older_journal_into_force() {
    let mut current = uncleared_journal();
    let mut old = current.clone();
    old.blocks[0][100] ^= 1;
    write_f(&mut current, 9);
    let mut device = Rollback {
        disk: current,
        old: Some(old.clone()),
        fail_next: false,
    };
    let mut fs = Fs::mount_sealed(&mut device, SEAL).unwrap();
    let (file, _, _) = fs.lookup("/f").unwrap();
    fs.device_mut().fail_next = true;
    assert_eq!(fs.write_at(file, 0, b"x"), Err(Error::Device));
    assert_eq!(fs.lookup("/f").err(), Some(Error::Corrupt));
    assert!(device.disk.blocks == old.blocks, "the older journal landed");
}

/// A device that, after a failed write, serves a plain volume of another
/// geometry, one block longer with the same inodes and journal, is refused
/// by the recovery rather than read with the geometry mounted.
#[test]
fn a_failed_write_cannot_swap_in_a_volume_of_another_geometry() {
    let mut current = disk(1100);
    let mut fs = Fs::format_with_key(&mut current, 1024, [1; 16]).unwrap();
    fs.create("/f", Kind::File).unwrap();
    drop(fs);
    let mut other = disk(1100);
    let mut fs = Fs::format_with_key(&mut other, 1025, [1; 16]).unwrap();
    fs.create("/f", Kind::File).unwrap();
    drop(fs);
    let mut device = Rollback {
        disk: current,
        old: Some(other),
        fail_next: false,
    };
    let mut fs = Fs::mount(&mut device).unwrap();
    let (file, _, _) = fs.lookup("/f").unwrap();
    fs.device_mut().fail_next = true;
    assert_eq!(fs.write_at(file, 0, b"x"), Err(Error::Device));
    assert_eq!(fs.lookup("/f").err(), Some(Error::Corrupt));
}

/// Data long enough that one transaction cannot hold it, so that
/// `create_file` writes it to an orphan first.
fn long_data() -> Vec<u8> {
    (0..200 * BLOCK)
        .map(|at| u8::try_from(at % 253).unwrap())
        .collect()
}

/// A write or flush error the disk does not repeat, at any step of
/// `create_file`, leaves the file whole or absent, never empty or partial;
/// the next try creates it, and a remount keeps it.
fn a_created_file_is_whole_or_absent_after_any_failed_step(data: &[u8], miri_stride: usize) {
    let mut base = disk(1024);
    drop(Fs::format_with_key(&mut base, 1024, [1; 16]).unwrap());
    let mut failed_one = false;
    for fail in (0..).step_by(scaled(1, miri_stride)) {
        assert!(fail < 5000, "no step of the creation fails");
        let mut flaky = Flaky {
            disk: base.clone(),
            fail,
        };
        let mut fs = Fs::mount(&mut flaky).unwrap();
        if fs.create_file("/n", data).is_ok() {
            assert!(failed_one, "fail={fail}: no step failed");
            break;
        }
        failed_one = true;
        match read_all(&mut fs, "/n") {
            Err(Error::NotFound) => {
                fs.create_file("/n", data)
                    .unwrap_or_else(|error| panic!("fail={fail}: {error:?}"));
            }
            seen => assert_eq!(seen.as_deref(), Ok(data), "fail={fail}"),
        }
        drop(fs);
        let mut fs = Fs::mount(&mut flaky).unwrap();
        assert_eq!(read_all(&mut fs, "/n").as_deref(), Ok(data), "fail={fail}");
    }
}

#[test]
fn a_short_created_file_is_whole_or_absent_after_any_failed_step() {
    a_created_file_is_whole_or_absent_after_any_failed_step(&counting(), 5);
}

#[test]
fn a_long_created_file_is_whole_or_absent_after_any_failed_step() {
    a_created_file_is_whole_or_absent_after_any_failed_step(&long_data(), 97);
}

/// Writes the disk takes for `change` on a fresh volume.
fn writes_for(change: impl FnOnce(&mut Fs<&mut Disk>)) -> usize {
    let mut disk = disk(1024);
    drop(Fs::format(&mut disk, 1024).unwrap());
    disk.writes_left = Some(usize::MAX);
    change(&mut Fs::mount(&mut disk).unwrap());
    usize::MAX.checked_sub(disk.writes_left.unwrap()).unwrap()
}

/// Data one transaction holds goes in that one transaction, without the
/// orphan that long data needs.
#[test]
fn a_short_created_file_costs_less_than_a_create_and_a_write() {
    let data = counting();
    let together = writes_for(|fs| {
        fs.create_file("/n", &data).unwrap();
    });
    let apart = writes_for(|fs| {
        let inode = fs.create("/n", Kind::File).unwrap();
        fs.write(inode, &data).unwrap();
    });
    assert!(together < apart, "{together} writes, {apart} apart");
}

/// A power cut at any write of `create_file` leaves the file whole or
/// absent, whether one transaction holds its data or not.
#[test]
fn every_crash_point_of_a_creation_leaves_the_file_whole_or_absent() {
    every_crash_point_of_creating(&counting(), 5);
    every_crash_point_of_creating(&long_data(), 97);
}

fn every_crash_point_of_creating(data: &[u8], miri_stride: usize) {
    let mut base = disk(1024);
    drop(Fs::format(&mut base, 1024).unwrap());
    for budget in (0..).step_by(scaled(1, miri_stride)) {
        assert!(budget < 5000, "no write budget lets the creation finish");
        let mut disk = Disk {
            blocks: base.blocks.clone(),
            broken: false,
            writes_left: Some(budget),
        };
        let done = Fs::mount(&mut disk)
            .unwrap()
            .create_file("/n", data)
            .is_ok();
        disk.writes_left = None;
        let mut fs = Fs::mount(&mut disk).unwrap();
        let seen = fs.lookup("/n").and_then(|(inode, _, size)| {
            let mut read = std::vec![0; usize::try_from(size).unwrap()];
            fs.read(inode, 0, &mut read).map(|_| read)
        });
        if done {
            assert_eq!(seen.as_deref(), Ok(data), "budget {budget}");
            break;
        }
        assert!(
            seen == Err(Error::NotFound) || seen.as_deref() == Ok(data),
            "budget {budget} left {:?}",
            seen.map(|read| read.len())
        );
    }
}

/// A disk with a write cache that a power loss can take. It fails the next
/// `failing` flushes, the last of which may lose the cache, and then takes
/// `left` more writes and flushes before the power goes.
struct Cached {
    durable: Disk,
    cache: Vec<(u64, [u8; BLOCK])>,
    /// The writes in the cache when the flush failed.
    unflushed: usize,
    failing: usize,
    loses_cache: bool,
    left: Option<usize>,
}

impl Cached {
    fn out_of_power(&mut self) -> bool {
        match self.left {
            Some(0) => return true,
            Some(left) => self.left = left.checked_sub(1),
            None => {}
        }
        false
    }

    /// The disk after the power loss: the writes the failed flush left in
    /// the cache are gone, those after them landed.
    fn after_the_loss(mut self) -> Disk {
        for (block, data) in self.cache.iter().skip(self.unflushed) {
            assert!((&mut self.durable).write(*block, data));
        }
        self.durable
    }
}

impl Device for &mut Cached {
    fn read(&mut self, block: u64, data: &mut [u8; BLOCK]) -> bool {
        match self.cache.iter().rfind(|(at, _)| *at == block) {
            Some((_, cached)) => {
                *data = *cached;
                true
            }
            None => (&mut self.durable).read(block, data),
        }
    }

    fn write(&mut self, block: u64, data: &[u8; BLOCK]) -> bool {
        let powered = !self.out_of_power();
        if powered {
            self.cache.push((block, *data));
        }
        powered
    }

    fn flush(&mut self) -> bool {
        if self.out_of_power() {
            return false;
        }
        if let Some(more) = self.failing.checked_sub(1) {
            self.failing = more;
            if more == 0 && self.loses_cache {
                self.cache.clear();
            }
            self.unflushed = self.cache.len();
            return false;
        }
        self.unflushed = 0;
        core::mem::take(&mut self.cache)
            .iter()
            .all(|(block, data)| (&mut self.durable).write(*block, data))
    }
}

/// Fails `failing` flushes, the first in a commit that writes `/f` and the
/// next in the recovery that a read starts: a power loss at any step of the
/// next change leaves the file as before that commit or as after it, never
/// half of each.
fn a_power_loss_never_tears_a_commit(sealed: bool, failing: usize, loses_cache: bool) {
    let mut base = disk(1024);
    let mut fs = if sealed {
        Fs::format_sealed(&mut base, 1024, [1; 16], SEAL).unwrap()
    } else {
        Fs::format_with_key(&mut base, 1024, [1; 16]).unwrap()
    };
    let file = fs.create("/f", Kind::File).unwrap();
    fs.write(file, &[1; 3000]).unwrap();
    drop(fs);
    for left in (0..60).step_by(scaled(1, 13)) {
        let mut cached = Cached {
            durable: base.clone(),
            cache: Vec::new(),
            unflushed: 0,
            failing,
            loses_cache,
            left: None,
        };
        let mut fs = mount_as(&mut cached, sealed).unwrap();
        assert_eq!(fs.write_at(file, 0, &[8; 3000]), Err(Error::Device));
        if failing > 1 {
            fs.lookup("/f").unwrap();
        }
        assert_eq!(fs.device_mut().failing, 0);
        fs.device_mut().left = Some(left);
        let made = fs.create("/g", Kind::File);
        assert!(made.is_ok() || made == Err(Error::Device), "{made:?}");
        drop(fs);
        let mut left_behind = Refusing {
            disk: cached.after_the_loss(),
            takes: usize::MAX,
            refused: 0,
            unreadable: false,
        };
        let mut fs = mount_as(&mut left_behind, sealed).unwrap();
        let seen = read_f_now(&mut fs).unwrap();
        assert!(
            seen == [1; 3000] || seen == [8; 3000],
            "sealed={sealed} left={left}: /f is torn"
        );
    }
}

/// The commit is in the journal only as far as the disk's cache.
#[test]
fn a_power_loss_after_a_failed_flush_never_tears_a_commit() {
    for &sealed in KINDS {
        a_power_loss_never_tears_a_commit(sealed, 1, false);
    }
}

/// The commit is in memory alone, as the cache lost its journal.
#[test]
fn a_power_loss_after_a_flush_lost_the_journal_never_tears_a_commit() {
    for &sealed in KINDS {
        a_power_loss_never_tears_a_commit(sealed, 2, true);
    }
}

/// A disk that, when a write fails, serves an older genuine journal and
/// refuses writes, and then comes back: the recovery refuses that journal
/// and forgets it, so the next change does not write it over the volume.
#[test]
fn a_refused_journal_is_never_written_home() {
    let mut current = uncleared_journal();
    let mut old = current.clone();
    old.blocks[0][100] ^= 1;
    write_f(&mut current, 9);
    let mut refusing = Refusing {
        disk: current.clone(),
        takes: usize::MAX,
        refused: 0,
        unreadable: false,
    };
    let mut fs = mount_as(&mut refusing, true).unwrap();
    let (file, _, _) = fs.lookup("/f").unwrap();
    **fs.device_mut() = Refusing {
        disk: old,
        takes: 0,
        refused: 0,
        unreadable: false,
    };
    assert_eq!(fs.write_at(file, 0, b"x"), Err(Error::Device));
    assert_eq!(fs.lookup("/f").err(), Some(Error::Corrupt));
    fs.device_mut().disk = current;
    fs.device_mut().takes = usize::MAX;
    fs.create("/g", Kind::File).unwrap();
    assert_eq!(read_f_now(&mut fs).unwrap(), [9; 3000]);
}

/// A service moves its volume through several frames of a small stack, so the
/// volume keeps lists of blocks on the heap. This bounds the volume alone, not
/// the depth of the calls.
#[test]
fn a_volume_is_small_enough_to_move_on_a_service_stack() {
    let size = size_of::<Fs<&mut Disk>>();
    assert!(size <= 3 * BLOCK, "{size}");
}
