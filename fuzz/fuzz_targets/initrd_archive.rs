//! A hostile initrd archive. The fuzzer's bytes choose a few files, which
//! are archived and must read back exactly, then XOR bytes anywhere in the
//! archive. Reading the changed archive must not panic, and every file it
//! gives must have a name and lie inside the archive; after an error it gives
//! nothing more.
#![no_main]

use adkos_initrd::{File, files};
use libfuzzer_sys::fuzz_target;

const BLOCK: usize = 512;
const MAX_FILES: u8 = 4;
const MAX_NAME: u8 = 99;
const MAX_DATA: usize = 2048;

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

/// Files with names of 1 to 99 lowercase letters and up to [`MAX_DATA`]
/// bytes each.
fn chosen(data: &mut &[u8]) -> Vec<(String, Vec<u8>)> {
    (0..next(data) % (MAX_FILES + 1))
        .map(|_| {
            let len = usize::from(next(data) % MAX_NAME + 1);
            let name = (0..len)
                .map(|_| char::from(b'a' + next(data) % 26))
                .collect();
            let size = usize::from(u16::from_le_bytes([next(data), next(data)])) % (MAX_DATA + 1);
            (name, take(data, size).to_vec())
        })
        .collect()
}

fn lies_in(inner: &[u8], outer: &[u8]) -> bool {
    let outer = outer.as_ptr_range();
    let inner = inner.as_ptr_range();
    outer.start <= inner.start && inner.end <= outer.end
}

fn reads_back(archive: &[u8], expected: &[(String, Vec<u8>)]) {
    let read: Vec<File> = files(archive).map(Result::unwrap).collect();
    assert_eq!(read.len(), expected.len());
    for (file, (name, data)) in read.iter().zip(expected) {
        assert_eq!(file.name, name);
        assert_eq!(file.data, &data[..]);
    }
}

fn check_hostile(archive: &[u8]) {
    let mut reader = files(archive);
    let mut given = 0;
    while let Some(entry) = reader.next() {
        given += 1;
        assert!(given <= archive.len() / BLOCK);
        match entry {
            Ok(file) => {
                assert!(!file.name.is_empty() && !file.name.contains('\0'));
                assert!(lies_in(file.data, archive));
            }
            Err(_) => {
                assert_eq!(reader.next(), None);
                return;
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let mut data = data;
    let expected = chosen(&mut data);
    let entries: Vec<(&str, &[u8])> = expected
        .iter()
        .map(|(name, contents)| (name.as_str(), &contents[..]))
        .collect();
    let mut archive = adkos_initrd::archive(&entries);
    reads_back(&archive, &expected);
    for change in data.chunks_exact(3) {
        let at = usize::from(u16::from_le_bytes([change[0], change[1]])) % archive.len();
        archive[at] ^= change[2];
    }
    check_hostile(&archive);
});
