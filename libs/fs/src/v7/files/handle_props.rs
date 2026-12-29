//! What is asked for from the handle of a directory or a file: pages of names,
//! moves below it and dates. Miri would take hours over the largest.
#![cfg(not(miri))]

extern crate std;

use std::collections::BTreeSet;
use std::format;
use std::vec::Vec;

use super::super::groups::MIN_BLOCKS;
use super::super::inode::Kind;
use super::super::volume::tests::{Disk, create, mounted};
use super::tree_props::{BLOCKS, check_whole, fresh};
use super::*;
use crate::siphash::siphash;

#[test]
fn a_directory_moves_below_a_handle_but_never_below_itself() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    for path in ["lent", "lent/a", "lent/a/b", "lent/c", "a"] {
        files.create(path, Kind::Directory, 1).unwrap();
    }
    let (lent, _) = files.lookup("lent").unwrap();
    let (moved, _) = files.lookup("lent/a").unwrap();
    for to in ["a/x", "a/b/x", "/a//b/x"] {
        let refused = files.rename_below(lent, "a", to, 2);
        assert_eq!(refused, Err(Error::BadName), "{to}");
    }
    assert_eq!(files.rename_below(lent, "a", "c/a", 2), Ok(()));
    assert_eq!(files.lookup("lent/c/a").unwrap().0, moved);
    assert!(files.lookup("lent/c/a/b").is_ok());
    let outside = files.rename_below(lent, "c", "../c", 2);
    assert!(outside.is_err());
    files.remove("lent/c/a/b", 3).unwrap();
    files.remove("lent/c/a", 3).unwrap();
    let gone = files.rename_below(moved, "x", "y", 4);
    assert_eq!(gone, Err(Error::NotFound));
    check_whole(&mut files);
}

#[test]
fn a_date_that_was_set_stays_after_a_power_loss_until_the_next_change() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    let owner = files.create_with("a", &[1; 9], 5).unwrap();
    files.commit().unwrap();
    files.set_date(owner, 2, 7).unwrap();
    files.commit().unwrap();
    drop(files);
    disk.lose_power();
    let mut files = Files::mount(mounted(&mut disk, MIN_BLOCKS)).unwrap();
    let dates = |files: &mut Files<&mut Disk>| {
        let inode = files.open(owner).unwrap();
        (inode.created, inode.content_changed, inode.inode_changed)
    };
    assert_eq!(dates(&mut files), (5, 2, 7));
    files.write(owner, 0, &[2], 8).unwrap();
    assert_eq!(dates(&mut files), (5, 8, 8));
    assert_eq!(files.set_date(ROOT, 2, 9), Err(Error::IsDirectory));
    files.remove("a", 9).unwrap();
    assert_eq!(files.set_date(owner, 2, 9), Err(Error::NotFound));
}

/// The names of the root from the one after `after` on, in pages of `most`,
/// with `change` run between two pages.
fn pages(
    files: &mut Files<&mut Disk>,
    most: usize,
    mut change: impl FnMut(&mut Files<&mut Disk>, &[u8]),
) -> Vec<Vec<u8>> {
    let mut names: Vec<Vec<u8>> = Vec::new();
    loop {
        let last = names.last().cloned().unwrap_or_default();
        let page = files.list_after(ROOT, &last, most).unwrap();
        if page.is_empty() {
            return names;
        }
        names.extend(page.into_iter().map(|one| one.name));
        change(files, names.last().unwrap());
    }
}

#[test]
fn what_stays_is_listed_once_whatever_changes_between_two_pages() {
    let mut disk = Disk::default();
    let mut files = Files::mount(create(&mut disk, BLOCKS)).unwrap();
    let stays = |at: usize| format!("stays-{at}-{}", "x".repeat(at % 200));
    for at in 0..600 {
        files.create(&stays(at), Kind::File, 1).unwrap();
        files.create(&format!("goes-{at}"), Kind::File, 1).unwrap();
    }
    let all: Vec<_> = files.list_after(ROOT, b"", usize::MAX).unwrap();
    let all: Vec<_> = all.into_iter().map(|one| one.name).collect();
    assert_eq!(all.len(), 1200);
    for most in [1, 7, 97, usize::MAX] {
        assert_eq!(pages(&mut files, most, |_, _| {}), all);
    }
    let mut made = 0;
    let listed = pages(&mut files, 7, |files, last| {
        let last = std::str::from_utf8(last).unwrap();
        if last.starts_with("goes") {
            files.remove(last, 2).unwrap();
        }
        for _ in 0..9 {
            let name = format!("new-{made}-{}", "y".repeat(made % 150));
            files.create(&name, Kind::File, 2).unwrap();
            made += 1;
        }
    });
    let once: BTreeSet<_> = listed.iter().collect();
    assert_eq!(once.len(), listed.len());
    assert!((0..600).all(|at| once.contains(&stays(at).into_bytes())));
    check_whole(&mut files);
}

#[test]
fn a_page_after_a_name_reads_no_node_before_it() {
    let mut disk = Disk::default();
    let mut files = Files::mount(create(&mut disk, BLOCKS)).unwrap();
    for at in 0..3000 {
        let name = format!("{at}-{}", "x".repeat(200));
        files.create(&name, Kind::File, 1).unwrap();
    }
    files.volume.commit().unwrap();
    let all = files.list_after(ROOT, b"", usize::MAX).unwrap();
    assert_eq!(all.len(), 3000);
    let mut page = |after: &[u8]| {
        let before = files.volume.device().reads;
        let page = files.list_after(ROOT, after, 1).unwrap();
        (page, files.volume.device().reads - before)
    };
    let (_, first) = page(b"");
    for at in (0..all.len()).step_by(97) {
        let (next, reads) = page(&all[at].name);
        assert_eq!(next.first(), all.get(at + 1));
        assert!(reads <= first + 3, "{at}");
    }
    assert_eq!(page(&all[2999].name).0, Vec::new());
}

#[test]
fn a_page_goes_into_a_deep_node_after_the_name_from_its_start() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, BLOCKS);
    let key = files.name_key().unwrap();
    let byte = |name: &str, at: usize| siphash(key, name.as_bytes()).to_be_bytes()[at];
    let mut names = (0..).map(|at| format!("{at}-{}", "x".repeat(200)));
    for name in names.by_ref().filter(|name| byte(name, 0) == 0x7f).take(40) {
        files.create(&name, Kind::File, 1).unwrap();
    }
    let before = names.find(|name| byte(name, 0) < 0x7f && byte(name, 1) > 0x80);
    let listed = files.list_after(ROOT, before.unwrap().as_bytes(), usize::MAX);
    assert_eq!(listed, files.list_after(ROOT, b"", usize::MAX));
    assert_eq!(listed.unwrap().len(), 40);
}

#[test]
fn a_page_of_names_reads_only_their_inodes() {
    let mut disk = Disk::default();
    let mut files = fresh(&mut disk, MIN_BLOCKS);
    for at in 0..300 {
        files.create(&format!("{at}"), Kind::File, 1).unwrap();
    }
    let all = files.list(ROOT, 0, usize::MAX).unwrap();
    for (first, most) in [
        (0, 1),
        (0, 7),
        (150, 7),
        (299, 7),
        (300, 7),
        (usize::MAX, 7),
    ] {
        let page = files.list(ROOT, first, most).unwrap();
        let expected: Vec<_> = all.iter().skip(first).take(most).collect();
        assert_eq!(page.iter().collect::<Vec<_>>(), expected);
    }
    files.volume.commit().unwrap();
    let mut reads = |most| {
        let before = files.volume.device().reads;
        files.list(ROOT, 0, most).unwrap();
        files.volume.device().reads - before
    };
    assert!(10 * reads(2) < reads(300));
}
