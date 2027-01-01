//! The files of a volume of format 7 that a compromised release left with any
//! metadata, under genuine tags. Nothing may panic, loop, take more memory than
//! the volume explains or leave the volume, and while nothing was changed by
//! hand every file reads as what was written.
#![no_main]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use adkos_crypto::{Secret, Xts};
use adkos_fs::v7::crypt::Keys;
use adkos_fs::v7::directory::Entry as Name;
use adkos_fs::v7::extents::Owner;
use adkos_fs::v7::files::{Files, Listed, MAX_DRAFT, ROOT};
use adkos_fs::v7::groups::GROUP;
use adkos_fs::v7::inode::{Extent, FILE_KEY, Kind};
use adkos_fs::v7::log::Entry;
use adkos_fs::v7::volume::{Device, Error, Identity, New, Volume};
use adkos_fs::v7::{BLOCK, Block, TAG};
use libfuzzer_sys::arbitrary::{Result, Unstructured};
use libfuzzer_sys::fuzz_target;

const BLOCKS: u64 = 2 * GROUP;
/// The most steps of a run, so that each one stays short.
const MAX_STEPS: usize = 32;
/// The most reads of the disk one operation may need.
const MAX_READS: usize = 1 << 16;
/// The reads since the last operation started.
static READS: AtomicUsize = AtomicUsize::new(0);
const PATHS: &[&str] = &["a", "b", "d", "d/a", "d/e", "d/e/a"];
/// The file with a key of its own.
const KEYED: &str = "k";

enum Step {
    Create(u8, bool),
    CreateWith(u8, u16, u8),
    Write(u8, u8, u16, u8),
    Replace(u8, u16, u8),
    /// As `Replace`, with a file made aside.
    Place(u8, u16, u8),
    Resize(u8, u8, u16),
    Remove(u8),
    Rename(u8, u8),
    /// Makes many names in a directory.
    Fill(u8, u8),
    /// Writes one block of every two, for a file of many extents.
    Scatter(u8, u8),
    /// Writes blocks of the file with a key, and gives it a size.
    Encrypted(u8, u8, u8, u16),
    /// Sets bytes of a block that is in use, under a genuine tag.
    Forge(u16, Vec<(u16, u8)>),
    /// Sets the first inode of each list and the count of inodes.
    ForgeLists(u8, u8, u8),
    /// Writes entries of the log, under a genuine tag.
    ForgeLog(Vec<Entry>),
    Remount,
}

impl Step {
    fn read(input: &mut Unstructured<'_>) -> Result<Self> {
        let (step, at, other): (u8, u8, u8) = input.arbitrary()?;
        Ok(match step % 15 {
            0 => Self::Create(at, false),
            1 => Self::Create(at, true),
            2 => Self::CreateWith(at, input.arbitrary()?, other),
            3 => Self::Write(at, other, input.arbitrary()?, input.arbitrary()?),
            4 if step >= 128 => Self::Place(at, input.arbitrary()?, other),
            4 => Self::Replace(at, input.arbitrary()?, other),
            5 => Self::Resize(at, other, input.arbitrary()?),
            6 => Self::Remove(at),
            7 => Self::Rename(at, other),
            8 => Self::Fill(at, other),
            9 => Self::Scatter(at, other),
            10 => Self::Forge(u16::from_le_bytes([at, other]), input.arbitrary()?),
            11 => Self::ForgeLists(at, other, input.arbitrary()?),
            12 => Self::Remount,
            13 => Self::Encrypted(at, other, input.arbitrary()?, input.arbitrary()?),
            _ => Self::ForgeLog(entries(input)?),
        })
    }
}

/// Entries whose numbers are small, so that they often name what there is.
fn entries(input: &mut Unstructured<'_>) -> Result<Vec<Entry>> {
    let mut entries = Vec::new();
    while entries.len() < 16 && input.arbitrary()? {
        let (kind, inode, other): (u8, u8, u8) = input.arbitrary()?;
        let (inode, other) = (u64::from(inode % 24), u64::from(other));
        let owner = Owner {
            inode,
            generation: other % 4,
        };
        entries.push(match kind % 7 {
            0 => Entry::Set {
                owner,
                size: u64::from(input.arbitrary::<u16>()?),
                created: 1,
                content_changed: 2,
                inode_changed: 3,
            },
            1 => {
                let (at, len): (u16, u8) = input.arbitrary()?;
                Entry::AddExtent {
                    inode,
                    extent: Extent {
                        logical: other,
                        physical: u64::from(at) % BLOCKS,
                        len: u32::from(len % 8),
                        unwritten: true,
                    },
                    tags: vec![[0; TAG]; usize::from(len % 8)],
                }
            }
            2 => Entry::FreeRange {
                inode,
                logical: other,
                blocks: input.arbitrary::<u32>()?.into(),
            },
            3 => Entry::Make {
                owner,
                created: 1,
                kind: if other < 128 {
                    Kind::File
                } else {
                    Kind::Directory
                },
                key: [0; FILE_KEY],
            },
            kind @ (4 | 5) => {
                let name = Name {
                    inode,
                    name: Box::from(&b"abde"[usize::from(input.arbitrary::<u8>()? % 4)..][..1]),
                };
                let directory = other % 24;
                if kind == 4 {
                    Entry::AddName { directory, name }
                } else {
                    Entry::RemoveName { directory, name }
                }
            }
            _ => Entry::Free(owner),
        });
    }
    Ok(entries)
}

#[derive(Default)]
struct Disk {
    blocks: BTreeMap<u64, Block>,
}

impl Device for &mut Disk {
    fn read(&mut self, first: u64, blocks: &mut [Block]) -> bool {
        assert!(READS.fetch_add(1, Relaxed) < MAX_READS);
        for (number, block) in (first..).zip(blocks) {
            assert!(number < BLOCKS);
            *block = self.blocks.get(&number).copied().unwrap_or([0x5a; BLOCK]);
        }
        true
    }

    fn write(&mut self, first: u64, blocks: &[Block]) -> bool {
        for (number, block) in (first..).zip(blocks) {
            assert!(number < BLOCKS);
            self.blocks.insert(number, *block);
        }
        true
    }

    fn flush(&mut self) -> bool {
        true
    }

    fn discard(&mut self, first: u64, len: u64) {
        for number in first..first + len {
            assert!(number < BLOCKS);
            self.blocks.remove(&number);
        }
    }
}

fn keys() -> Keys {
    Keys {
        data: Xts::new(&std::array::from_fn(|at| at as u8)),
        tag: Secret::new([1; 32]),
        superblock: Secret::new([2; 32]),
        digest: Secret::new([3; 32]),
        log: Secret::new([4; 32]),
    }
}

const IDENTITY: Identity = Identity {
    suite: 1,
    volume: [9; 32],
    available: BLOCKS,
};

const NEW: New = New {
    name_key: [4; 16],
    epoch: 5,
    header_generation: 6,
    created: 7,
};

/// What each path holds: `None` for a directory.
type Model = BTreeMap<String, Option<Vec<u8>>>;

fn path(at: u8) -> &'static str {
    PATHS[usize::from(at) % PATHS.len()]
}

fn offset(block: u8, byte: u16) -> usize {
    usize::from(block % 24) * BLOCK + usize::from(byte) % BLOCK
}

/// The length of what a step writes, a few blocks at most.
fn len(len: u16) -> usize {
    usize::from(len) % (5 * BLOCK)
}

fn put(content: &mut Vec<u8>, at: usize, data: &[u8]) {
    if !data.is_empty() {
        content.resize(content.len().max(at + data.len()), 0);
        content[at..at + data.len()].copy_from_slice(data);
    }
}

fn write(files: &mut Files<&mut Disk>, model: &mut Model, path: &str, at: usize, data: &[u8]) {
    READS.store(0, Relaxed);
    let Ok((owner, _)) = files.lookup(path) else {
        return;
    };
    if files.write(owner, at as u64, data, 2).is_ok()
        && let Some(Some(content)) = model.get_mut(path)
    {
        put(content, at, data);
    }
}

/// Whether a step is an operation on the files, and not on the disk under them.
fn is_change(step: &Step) -> bool {
    !matches!(
        step,
        Step::Forge(..) | Step::ForgeLists(..) | Step::ForgeLog(_) | Step::Remount
    )
}

fn change(files: &mut Files<&mut Disk>, model: &mut Model, step: &Step, is_forged: bool) {
    READS.store(0, Relaxed);
    match *step {
        Step::Create(at, is_directory) => {
            let kind = if is_directory {
                Kind::Directory
            } else {
                Kind::File
            };
            if files.create(path(at), kind, 1).is_ok() {
                model.insert(path(at).into(), (!is_directory).then(Vec::new));
            }
        }
        Step::CreateWith(at, size, byte) => {
            let data = vec![byte; len(size)];
            if files.create_with(path(at), &data, 1).is_ok() {
                model.insert(path(at).into(), Some(data));
            }
        }
        Step::Write(at, block, byte, value) => {
            let data = vec![value; len(byte)];
            write(files, model, path(at), offset(block, byte), &data);
        }
        Step::Replace(at, size, byte) => {
            let data = vec![byte; len(size)];
            let found = files.lookup(path(at));
            if found.is_ok_and(|(owner, _)| files.replace(owner, &data, 3).is_ok()) {
                model.insert(path(at).into(), Some(data));
            }
        }
        Step::Place(at, size, byte) => {
            let data = vec![byte; len(size)];
            if place(files, path(at), &data).is_ok() {
                model.insert(path(at).into(), Some(data));
            }
        }
        Step::Resize(at, block, byte) => {
            let size = offset(block, byte);
            let found = files.lookup(path(at));
            if found.is_ok_and(|(owner, _)| files.resize(owner, size as u64, 4).is_ok())
                && let Some(Some(content)) = model.get_mut(path(at))
            {
                content.resize(size, 0);
            }
        }
        Step::Remove(at) => {
            if files.remove(path(at), 5).is_ok() {
                model.remove(path(at));
            }
        }
        Step::Rename(from, to) => rename(files, model, path(from), path(to)),
        Step::Fill(at, count) => {
            for name in 0..count % 64 {
                READS.store(0, Relaxed);
                let path = format!("{}/{name}{}", path(at), "-".repeat(200));
                if files.create(&path, Kind::File, 6).is_ok() {
                    model.insert(path, Some(Vec::new()));
                }
            }
        }
        Step::Scatter(at, count) => {
            for part in 0..usize::from(count % 160) {
                write(files, model, path(at), 2 * part * BLOCK, &[1]);
            }
        }
        Step::Encrypted(first, blocks, last, byte) => {
            let contents = vec![[first ^ blocks; BLOCK]; usize::from(blocks % 6)];
            encrypted(
                files,
                model,
                usize::from(first % 24),
                &contents,
                offset(last, byte),
                is_forged,
            );
        }
        Step::Forge(..) | Step::ForgeLists(..) | Step::ForgeLog(_) | Step::Remount => {}
    }
}

/// Replaces a file with one made aside, cut after it was longer, which is on the
/// disk by then when `data` is odd, and leaves another aside until the volume is
/// mounted again.
fn place(files: &mut Files<&mut Disk>, path: &str, data: &[u8]) -> std::result::Result<(), Error> {
    let named = files.lookup(path);
    let (above, name) = path.rsplit_once('/').unwrap_or(("", path));
    let (directory, _) = files.lookup(above)?;
    let aside = files.make_aside(3)?;
    let placed = files
        .write(aside, 0, data, 3)
        .and_then(|()| files.write(aside, data.len() as u64, data, 3))
        .and_then(|()| match data.len() % 2 {
            1 => lengthen(files, aside, data),
            _ => Ok(()),
        })
        .and_then(|()| files.resize(aside, data.len() as u64, 3))
        .and_then(|()| match named {
            Ok((owner, _)) => files.place(aside, owner, 3),
            Err(_) => files
                .place_in(aside, directory, name.as_bytes(), 3)
                .map(drop),
        });
    if placed.is_err() {
        files.drop_aside(aside);
    }
    if let Ok(left) = files.make_aside(3) {
        drop(files.write(left, 0, &[1], 3));
        if data.len() % 4 == 3 {
            drop(lengthen(files, left, data));
        }
    }
    placed
}

/// Has the file `aside` be on the disk but for `data` at its end.
fn lengthen(
    files: &mut Files<&mut Disk>,
    aside: Owner,
    data: &[u8],
) -> std::result::Result<(), Error> {
    let end = MAX_DRAFT as u64 + 1;
    files.resize(aside, end, 3)?;
    files.write(aside, end, data, 3)
}

/// Writes in the file with a key, which is made the first time. Its model holds
/// whole blocks.
fn encrypted(
    files: &mut Files<&mut Disk>,
    model: &mut Model,
    first: usize,
    contents: &[Block],
    size: usize,
    is_forged: bool,
) {
    let found = files.lookup(KEYED).map(|(owner, _)| owner);
    let made = found.or_else(|_| {
        let owner = files.next_owner()?;
        let mut key = [1; FILE_KEY];
        key[2..8].fill(0);
        let place = (ROOT, KEYED.as_bytes());
        files.create_with_key(place, Kind::File, (owner, key), 1)?;
        model.insert(KEYED.into(), Some(Vec::new()));
        Ok::<_, Error>(owner)
    });
    let last = made.and_then(|owner| files.read_encrypted(owner, (size / BLOCK) as u64, 1));
    let old = files.lookup(KEYED).map_or(0, |(_, inode)| inode.size);
    let written =
        made.and_then(|owner| files.write_encrypted(owner, first as u64, contents, size as u64, 7));
    if written.is_ok() && !is_forged {
        let is_brought = (first..first + contents.len()).contains(&(size / BLOCK));
        let cuts_a_block = (size as u64) < old && !size.is_multiple_of(BLOCK);
        assert!(!cuts_a_block || is_brought || last == Ok(vec![None]));
        assert_eq!(files.lookup(KEYED).unwrap().1.size, size as u64);
    }
    if written.is_ok()
        && let Some(Some(content)) = model.get_mut(KEYED)
    {
        content.resize(size.next_multiple_of(BLOCK), 0);
        put(content, first * BLOCK, contents.as_flattened());
    }
}

/// The whole blocks of a file with a key, zeros where one is not there.
fn read_encrypted(
    files: &mut Files<&mut Disk>,
    owner: Owner,
    size: usize,
) -> std::result::Result<Vec<u8>, Error> {
    let mut content = Vec::new();
    while content.len() < size {
        let blocks = files.read_encrypted(owner, (content.len() / BLOCK) as u64, usize::MAX)?;
        assert!(!blocks.is_empty());
        content.extend(
            blocks
                .into_iter()
                .flat_map(|block| block.unwrap_or([0; BLOCK])),
        );
    }
    Ok(content)
}

fn rename(files: &mut Files<&mut Disk>, model: &mut Model, from: &str, to: &str) {
    if files.rename(from, to, 6).is_err() || from == to {
        return;
    }
    let inside = format!("{from}/");
    let moved: Vec<String> = model.keys().cloned().collect();
    for old in moved {
        if (old == from || old.starts_with(&inside))
            && let Some(content) = model.remove(&old)
        {
            model.insert(format!("{to}{}", &old[from.len()..]), content);
        }
    }
}

/// Reads every file, and checks them while nothing was forged.
fn check(files: &mut Files<&mut Disk>, model: &Model, is_forged: bool) {
    for path in PATHS
        .iter()
        .copied()
        .chain(model.keys().map(String::as_str))
    {
        READS.store(0, Relaxed);
        let found = files.lookup(path);
        let expected = model.get(path);
        if !is_forged {
            assert_eq!(found.is_ok(), expected.is_some(), "{path}");
        }
        let Ok((owner, inode)) = found else {
            continue;
        };
        if inode.kind == Kind::Directory {
            let listed = files.list(owner, 0, usize::MAX);
            assert!(is_forged || listed.is_ok());
            check_pages(files, owner, listed, is_forged);
            continue;
        }
        let size = (inode.size as usize).min(1 << 22);
        if inode.has_key() {
            let read = read_encrypted(files, owner, size);
            assert!(is_forged || read.ok().as_ref() == expected.and_then(Option::as_ref));
            continue;
        }
        let mut content = vec![0; size];
        let read = files.read(owner, 0, &mut content);
        if !is_forged {
            assert_eq!(read, Ok(content.len()));
            assert!(expected == Some(&Some(content)), "{path}");
        }
    }
    let listed = files.list(ROOT, 0, usize::MAX);
    assert!(is_forged || listed.is_ok());
    check_pages(files, ROOT, listed, is_forged);
}

/// Checks that pages that go on from a name give each name of a list once.
fn check_pages(
    files: &mut Files<&mut Disk>,
    owner: Owner,
    listed: Result<Vec<Listed>, Error>,
    is_forged: bool,
) {
    let mut paged: Vec<Listed> = Vec::new();
    loop {
        let after = paged.last().map(|one| one.name.clone()).unwrap_or_default();
        READS.store(0, Relaxed);
        match files.list_after(owner, &after, 50) {
            Ok(page) if page.is_empty() => break,
            Ok(page) => paged.extend(page),
            Err(_) => return assert!(is_forged),
        }
    }
    if !is_forged {
        let sorted = |mut names: Vec<Listed>| {
            names.sort_by(|one, other| one.name.cmp(&other.name));
            names
        };
        assert_eq!(listed.map(sorted), Ok(sorted(paged)));
    }
}

/// Changes metadata by hand, as a release that was taken over would.
fn forge(
    volume: &mut Volume<&mut Disk>,
    places: &[u64],
    step: &Step,
) -> std::result::Result<(), Error> {
    match step {
        Step::Forge(at, changes) => {
            let Some(place) = places.get(usize::from(*at) % places.len().max(1)) else {
                return Ok(());
            };
            let mut content = [0; BLOCK];
            volume.read(*place, &mut content)?;
            for (at, byte) in changes {
                content[usize::from(*at) % BLOCK] = *byte;
            }
            volume.put(*place, &content)?;
        }
        Step::ForgeLists(free, unfinished, inodes) => {
            let superblock = volume.superblock_mut()?;
            superblock.first_free = u64::from(*free);
            superblock.first_unfinished = u64::from(*unfinished);
            superblock.inodes = u64::from(*inodes) * 16;
        }
        Step::ForgeLog(entries) => {
            volume.superblock_mut()?.epoch += 1;
            volume.commit()?;
            for entry in entries {
                let mut bytes = Vec::new();
                entry.encode(&mut bytes);
                volume.log(&bytes, 0)?;
            }
            return Ok(());
        }
        _ => {}
    }
    volume.commit()
}

fuzz_target!(|data: &[u8]| {
    let mut input = Unstructured::new(data);
    let mut steps = Vec::new();
    while !input.is_empty() && steps.len() < MAX_STEPS {
        let Ok(step) = Step::read(&mut input) else {
            break;
        };
        steps.push(step);
    }
    let mut disk = Disk::default();
    let volume = Volume::create(&mut disk, keys(), IDENTITY, &NEW);
    let space = volume.ok().unwrap().superblock().unwrap().space;
    let (mut model, mut is_forged) = (Model::new(), false);
    let mut steps = steps.iter().peekable();
    while steps.peek().is_some() {
        READS.store(0, Relaxed);
        let Ok(volume) = Volume::mount(&mut disk, keys(), IDENTITY) else {
            assert!(is_forged);
            return;
        };
        let Ok(mut files) = Files::mount(volume) else {
            assert!(is_forged);
            return;
        };
        let mut outside = None;
        for step in steps.by_ref() {
            if !is_change(step) {
                outside = Some(step);
                break;
            }
            change(&mut files, &mut model, step, is_forged);
        }
        while files.discard_some().is_ok_and(|has_more| has_more) {}
        check(&mut files, &model, is_forged);
        assert!(is_forged || files.lost() == 0);
        drop(files);
        if let Some(step) = outside
            && !matches!(step, Step::Remount)
        {
            is_forged = true;
            let used = disk.blocks.keys().copied();
            let places: Vec<u64> = used.filter(|at| space.holds_data(*at, 1)).collect();
            let Ok(mut volume) = Volume::mount(&mut disk, keys(), IDENTITY) else {
                return;
            };
            if forge(&mut volume, &places, step).is_err() {
                return;
            }
        }
    }
});
