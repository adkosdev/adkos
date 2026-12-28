use adkos_fs::v7::BLOCK;

use super::*;

const ANA: &str = "/users/ana/home";
const BO: &str = "/users/bo/home";

/// A directory made at `path`.
fn directory(shelf: &Shelf, path: &str) -> Owner {
    let next = shelf.next().unwrap();
    shelf.make(path, next, &[2; FILE_KEY]).unwrap();
    next
}

/// A file made as `name` of `directory`, with one block all `byte` and as
/// many bytes in use.
fn file(shelf: &Shelf, (directory, name): (Owner, &[u8]), byte: u8) -> Owner {
    let next = shelf.next().unwrap();
    shelf
        .create((directory, name), next, &[byte; FILE_KEY])
        .unwrap();
    shelf.write(next, &[byte; BLOCK], u64::from(byte)).unwrap();
    next
}

fn first(shelf: &Shelf, file: Owner) -> Option<u8> {
    let mut block = [0; BLOCK];
    shelf.read(file, &mut block).unwrap().then_some(block[0])
}

#[test]
fn it_keeps_the_files_of_each_directory_apart() {
    let shelf = Shelf::default();
    assert_eq!(shelf.open(ANA), Err(NOT_FOUND));
    let (ana, bo) = (directory(&shelf, ANA), directory(&shelf, BO));
    let note = file(&shelf, (ana, b"note"), 5);
    let his = file(&shelf, (bo, b"note"), 6);
    let other = file(&shelf, (ana, b"other"), 4);
    assert_eq!(shelf.open(ANA), Ok((ana, [2; FILE_KEY])));
    assert_eq!(shelf.find(ana, b"note"), Ok(((note, [5; FILE_KEY]), 5)));
    assert_eq!(shelf.find(bo, b"note"), Ok(((his, [6; FILE_KEY]), 6)));
    assert_eq!(shelf.find(bo, b"other"), Err(NOT_FOUND));
    assert_eq!(first(&shelf, note), Some(5));
    assert_eq!(first(&shelf, his), Some(6));
    assert_eq!(shelf.directories(), [ANA, BO]);
    assert_eq!(
        shelf.files(),
        [(note, 5), (his, 6), (other, 4)],
        "in the order they were made"
    );

    shelf.remove(ana, b"other").unwrap();
    assert_eq!(shelf.remove(ana, b"other"), Err(NOT_FOUND));
    assert_eq!(shelf.files(), [(note, 5), (his, 6)]);
    shelf.empty(ANA);
    assert_eq!(shelf.files(), [(his, 6)]);
    assert_eq!(shelf.directories(), [ANA, BO]);
    shelf.remove_directory(ANA);
    assert_eq!(shelf.directories(), [BO]);
    assert_eq!(shelf.files(), [(his, 6)]);
}

#[test]
fn a_file_is_made_only_as_the_next_one_and_changes_in_place() {
    let shelf = Shelf::default();
    let ana = directory(&shelf, ANA);
    let key = [3; FILE_KEY];
    assert_eq!(shelf.make("/other", ana, &key), Err(MOVED_ON));
    assert_eq!(shelf.create((ana, b"new"), ana, &key), Err(MOVED_ON));
    let next = shelf.next().unwrap();
    shelf.create((ana, b"new"), next, &key).unwrap();
    assert_eq!(first(&shelf, next), None);
    assert_eq!(shelf.files(), [], "one without content");

    shelf.write(next, &[1; BLOCK], 7).unwrap();
    shelf.write(next, &[9; BLOCK], 8).unwrap();
    assert_eq!(first(&shelf, next), Some(9));
    assert_eq!(shelf.files(), [(next, 8)]);
    let unknown = shelf.next().unwrap();
    assert_eq!(shelf.write(unknown, &[1; BLOCK], 1), Err(NOT_FOUND));
}

#[test]
fn a_file_renamed_over_another_takes_its_place() {
    let shelf = Shelf::default();
    let ana = directory(&shelf, ANA);
    file(&shelf, (ana, b"note"), 5);
    let new = file(&shelf, (ana, b"new"), 6);
    assert_eq!(shelf.rename(ana, b"none", b"note"), Err(NOT_FOUND));
    shelf.rename(ana, b"new", b"note").unwrap();
    assert_eq!(shelf.find(ana, b"note"), Ok(((new, [6; FILE_KEY]), 6)));
    assert_eq!(shelf.find(ana, b"new"), Err(NOT_FOUND));
    assert_eq!(shelf.files(), [(new, 6)]);
}
