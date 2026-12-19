//! A hostile initrd archive. After a first byte, the fuzzer's bytes are read
//! as an archive as they are; then they choose a few files, which are
//! archived and must read back exactly (the writer must refuse files that
//! share a name, which are then dropped but the first), and XOR bytes anywhere in that
//! archive. If the first byte says so, every block that then starts with
//! the ustar magic gets its checksum made right again, so that changed
//! headers reach the reader's fields rather than stop at the checksum.
//!
//! Reading must not panic; every file it gives has a name and its data lies
//! inside the archive, starts on a block after the one before and after its
//! own header; nothing follows an error; and every file that ends before the
//! first changed byte still reads back exactly, in its place, since the
//! kernel takes the first file of a name.
#![no_main]

use std::collections::HashSet;

use adkos_bytes::le;
use adkos_initrd::{Error, files};
use libfuzzer_sys::fuzz_target;

const BLOCK: usize = 512;
const MAX_FILES: u8 = 4;
const MAX_NAME: u8 = 100;
const MAX_DATA: usize = 2048;
const RESEAL: u8 = 1;
const MAGIC: std::ops::Range<usize> = 257..263;
const USTAR: &[u8] = b"ustar\0";
const CHECKSUM: std::ops::Range<usize> = 148..156;

/// Takes the next byte, or 0 once the input runs out.
fn next(data: &mut &[u8]) -> u8 {
    let Some((&byte, rest)) = data.split_first() else {
        return 0;
    };
    *data = rest;
    byte
}

/// Takes up to `len` bytes.
fn take<'a>(data: &mut &'a [u8], len: usize) -> &'a [u8] {
    let (taken, rest) = data.split_at(len.min(data.len()));
    *data = rest;
    taken
}

/// Files with names of 1 to 100 lowercase letters and up to [`MAX_DATA`]
/// bytes each.
fn chosen(data: &mut &[u8]) -> Vec<(String, Vec<u8>)> {
    (0..next(data) % (MAX_FILES + 1))
        .map(|_| {
            let len = usize::from(next(data) % MAX_NAME + 1);
            let name = (0..len)
                .map(|_| char::from(b'a' + next(data) % 26))
                .collect();
            let size = usize::from(le::u16([next(data), next(data)])) % (MAX_DATA + 1);
            (name, take(data, size).to_vec())
        })
        .collect()
}

/// Where `inner` starts in `outer`, if it lies inside it.
fn offset_in(inner: &[u8], outer: &[u8]) -> Option<usize> {
    let start = (inner.as_ptr() as usize).checked_sub(outer.as_ptr() as usize)?;
    (start + inner.len() <= outer.len()).then_some(start)
}

/// Writes the right checksum into every block that starts with the ustar
/// magic, as six octal digits, a NUL and a space.
fn reseal(archive: &mut [u8]) {
    for header in archive.as_chunks_mut::<BLOCK>().0 {
        if header[MAGIC] != *USTAR {
            continue;
        }
        header[CHECKSUM].fill(b' ');
        let sum: u32 = header.iter().map(|&byte| u32::from(byte)).sum();
        let field = format!("{sum:06o}\0 ");
        header[CHECKSUM].copy_from_slice(&field.as_bytes()[field.len() - 8..]);
    }
}

/// The archive the writer makes of `expected`.
fn archive_of(expected: &[(String, Vec<u8>)]) -> Result<Vec<u8>, Error> {
    let entries: Vec<(&str, &[u8])> = expected
        .iter()
        .map(|(name, contents)| (name.as_str(), &contents[..]))
        .collect();
    adkos_initrd::archive(&entries)
}

/// The archive of `expected` must read back exactly.
fn reads_back(archive: &[u8], expected: &[(String, Vec<u8>)]) {
    let read: Vec<_> = files(archive).map(Result::unwrap).collect();
    assert_eq!(read.len(), expected.len());
    for (file, (name, data)) in read.iter().zip(expected) {
        assert_eq!(file.name, name);
        assert_eq!(file.data, &data[..]);
    }
}

/// Reads a hostile archive and checks each file it gives, returning the
/// names and data of the files given before any error.
fn check_hostile(archive: &[u8]) -> Vec<(&str, &[u8])> {
    let mut reader = files(archive);
    let mut given = Vec::new();
    let mut next_data = BLOCK;
    while let Some(entry) = reader.next() {
        let Ok(file) = entry else {
            assert_eq!(reader.next(), None);
            break;
        };
        assert!(!file.name.is_empty() && !file.name.contains('\0'));
        let at = offset_in(file.data, archive).expect("the data lies in the archive");
        assert!(
            at.is_multiple_of(BLOCK) && at >= next_data,
            "{} at {at}",
            file.name
        );
        next_data = at + file.data.len().div_ceil(BLOCK) * BLOCK + BLOCK;
        given.push((file.name, file.data));
    }
    given
}

/// How many bytes each chosen file takes in the archive: its header and its
/// data padded to whole blocks.
fn ends(expected: &[(String, Vec<u8>)]) -> Vec<usize> {
    let mut end = 0;
    expected
        .iter()
        .map(|(_, data)| {
            end += BLOCK + data.len().div_ceil(BLOCK) * BLOCK;
            end
        })
        .collect()
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, mut data)) = data.split_first() else {
        return;
    };
    let mut raw = data.to_vec();
    if mode & RESEAL != 0 {
        reseal(&mut raw);
    }
    check_hostile(&raw);
    let mut expected = chosen(&mut data);
    let mut names = HashSet::new();
    let shared = !expected.iter().all(|(name, _)| names.insert(name.clone()));
    if shared {
        assert_eq!(archive_of(&expected), Err(Error::DuplicateName));
        let mut seen = HashSet::new();
        expected.retain(|(name, _)| seen.insert(name.clone()));
    }
    let written = archive_of(&expected).unwrap();
    reads_back(&written, &expected);
    let mut archive = written.clone();
    let (changes, _) = data.as_chunks::<3>();
    for &[low, high, value] in changes {
        let at = usize::from(le::u16([low, high])) % archive.len();
        archive[at] ^= value;
    }
    if mode & RESEAL != 0 {
        reseal(&mut archive);
    }
    let first_change = written
        .iter()
        .zip(&archive)
        .position(|(before, after)| before != after)
        .unwrap_or(archive.len());
    let given = check_hostile(&archive);
    let whole = ends(&expected)
        .iter()
        .take_while(|&&end| end <= first_change)
        .count();
    for ((name, contents), (read_name, read_data)) in expected.iter().zip(&given).take(whole) {
        assert_eq!((name.as_str(), &contents[..]), (*read_name, *read_data));
    }
    assert!(
        given.len() >= whole,
        "{} of {whole} unchanged files",
        given.len()
    );
});
