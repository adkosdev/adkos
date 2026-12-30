//! What a call to the files service takes apart from the call: how a listing
//! and a whole file are read in parts, and what a refusal means.
//!
//! Attack: `mutants libs/adkos/src/files/steps.rs`

use alloc::string::String;
use alloc::vec::Vec;

use adkos_protocols::{directory, open_file};

use super::{Fault, Kind, Refusal};
use crate::Error;

/// How many names a page of a directory told, the last of them, and whether
/// more follow.
pub(crate) struct Page {
    pub told: usize,
    pub last: Option<String>,
    pub more: bool,
}

/// Takes every page of a directory, each after the last name of the one
/// before. It fails past `most` names, and when more follow a page with none,
/// so that a listing always ends.
pub(crate) fn paged(
    most: usize,
    mut page: impl FnMut(&str) -> Result<Page, Fault>,
) -> Result<(), Fault> {
    let (mut after, mut told) = (String::new(), 0_usize);
    loop {
        let page = page(&after)?;
        told = told.saturating_add(page.told);
        if told > most {
            return Err(Fault::Channel(Error::NoMemory));
        }
        if !page.more {
            return Ok(());
        }
        after = page.last.ok_or(Fault::Channel(Error::BadCall))?;
    }
}

/// Calls `remove` with the kind of what is to go. A file is tried first, as
/// what is damaged is one.
pub(crate) fn either(remove: impl Fn(Kind) -> Result<(), Fault>) -> Result<(), Fault> {
    let is_directory = Refusal::Directory(directory::Failure::IsDirectory);
    match remove(Kind::File) {
        Err(fault) if fault == Fault::Failed(is_directory) => remove(Kind::Directory),
        removed => removed,
    }
}

/// How many times [`whole`] tries to read a file that another program puts new
/// bytes in the place of meanwhile.
const TRIES: usize = 4;

/// Up to `most` bytes of a file, all of the same `version`. `read` appends what
/// the file holds from an offset on, and nothing at its end.
pub(crate) fn whole(
    most: usize,
    version: impl Fn() -> Result<u64, Fault>,
    read: impl Fn(u64, &mut Vec<u8>) -> Result<usize, Fault>,
) -> Result<Vec<u8>, Fault> {
    for _ in 0..TRIES {
        let before = version()?;
        let mut bytes = Vec::new();
        while bytes.len() <= most {
            if read(bytes.len() as u64, &mut bytes)? == 0 {
                break;
            }
        }
        if version()? == before {
            let is_all = bytes.len() <= most;
            return is_all
                .then_some(bytes)
                .ok_or(Fault::Channel(Error::NoMemory));
        }
    }
    let busy = Refusal::Directory(directory::Failure::Busy);
    Err(Fault::Failed(busy))
}

/// The bytes of a page of memory.
pub(crate) const PAGE: u64 = 4096;

/// The most pages of a file that one call copies.
pub(crate) const MAX_COPIED: u64 = 256;

/// What `fill` copies of a file in as many pages as it is told, and how many
/// bytes: with room for one more than the file has, so that a copy that fills
/// it all is known to lack some, but for a file of the most pages.
pub(crate) fn copied<M>(
    size: impl Fn() -> Result<u64, Fault>,
    fill: impl Fn(u64) -> Result<(M, u64), Fault>,
) -> Result<(M, usize), Fault> {
    let too_large = Fault::Channel(Error::NoMemory);
    for _ in 0..TRIES {
        let pages = (size()? / PAGE).saturating_add(1).min(MAX_COPIED);
        let room = pages.saturating_mul(PAGE);
        let (memory, read) = fill(pages)?;
        if read < room || (pages == MAX_COPIED && size()? <= room) {
            let read = usize::try_from(read).map_err(|_| too_large)?;
            return Ok((memory, read));
        }
        if pages == MAX_COPIED {
            return Err(too_large);
        }
    }
    let busy = Refusal::Directory(directory::Failure::Busy);
    Err(Fault::Failed(busy))
}

/// What `refusal` means to the person who typed the line, and what to type
/// instead.
#[must_use]
pub const fn explain(refusal: Refusal) -> &'static str {
    use {directory::Failure as Directory, open_file::Failure as File};
    match refusal {
        Refusal::Directory(Directory::Refused) | Refusal::File(File::Refused) => {
            "that place is kept by the users service; the shell cannot reach it"
        }
        Refusal::Directory(Directory::NotFound | Directory::Gone) | Refusal::File(File::Gone) => {
            "no such file or directory; ls shows what is there"
        }
        Refusal::Directory(Directory::Exists) | Refusal::File(File::Exists) => {
            "a file or directory of that name exists; pick another name"
        }
        Refusal::Directory(Directory::NotEmpty) => {
            "the directory is not empty; rm what it holds first"
        }
        Refusal::Directory(Directory::NotDirectory) => {
            "a part of the path is a file; ls its parent to see which"
        }
        Refusal::Directory(Directory::IsDirectory) => {
            "it is a directory; ls it, or rm it once it is empty"
        }
        Refusal::Directory(Directory::BadName) => {
            "a name has 1 to 255 bytes, without white space at its ends, / or control characters, with each accented letter as one character (Unicode NFC), and is not . or ..; a directory cannot move into itself"
        }
        Refusal::Directory(Directory::Busy) => {
            "another program is using or changing it; try again once it is done"
        }
        Refusal::Directory(Directory::NoRoom) | Refusal::File(File::NoRoom) => {
            "no room is left on the volume or in that directory; rm what you no longer need"
        }
        Refusal::Directory(Directory::ReadOnly) | Refusal::File(File::ReadOnly) => {
            "the volume takes no changes; copy out what you still need"
        }
        Refusal::Directory(Directory::Failed) | Refusal::File(File::Failed) => {
            "the disk failed, or what it holds is damaged; try again, and copy out what you still need"
        }
        Refusal::Directory(Directory::Full) | Refusal::File(File::Full) => {
            "programs have too many files open; close one and try again"
        }
        Refusal::File(File::TooLarge) => "it is larger than a file can be; write less",
        _ => "the files service refused it for a reason newer than this shell",
    }
}
