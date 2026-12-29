//! Calls to the files service over `directory` and `open_file`: a program
//! opens what is below a directory that it was lent, by its path from there.
//!
//! Attack: pending PRE-2, the IDL generates a fuzz target and a proof per
//! protocol

use alloc::string::String;
use alloc::vec::Vec;

use adkos_protocols::{directory, open_file};
use adkos_wire::{Bytes, MAX_MESSAGE, Text, Wire};

pub use adkos_protocols::directory::{About, Entry, How, Kind, MAX_NAME, MAX_PATH, Rights};

use super::protocol::{self, patience};
use super::{Error, release};

/// Why the service did not do what was asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    Directory(directory::Failure),
    File(open_file::Failure),
}

/// Why a call did not succeed.
pub type Fault = protocol::Fault<Refusal>;

/// A directory that `files` serves on a channel.
#[derive(Debug)]
pub struct Directory(u64);

/// A file, open with the rights it was asked for.
#[derive(Debug)]
pub struct File(u64);

impl Drop for Directory {
    fn drop(&mut self) {
        release(self.0);
    }
}

impl Drop for File {
    fn drop(&mut self) {
        release(self.0);
    }
}

fn ask<'b, T: Wire<'b>>(
    directory: u64,
    request: &directory::Request<'_>,
    buffer: &'b mut [u8; MAX_MESSAGE],
    slot: &'b mut u64,
) -> Result<T, Fault> {
    protocol::ask(
        directory,
        patience::FILES,
        |call, bytes, handles| request.encode(call, directory::SINCE, bytes, handles),
        (buffer, slot),
        directory::SINCE,
        |code| directory::Failure::from_value(code).map(Refusal::Directory),
    )
}

fn done(directory: u64, request: &directory::Request<'_>) -> Result<(), Fault> {
    ask::<directory::MakeResponse>(directory, request, &mut [0; MAX_MESSAGE], &mut 0).map(drop)
}

/// Opens the file at `path` below the `directory` of a channel.
pub fn open(directory: u64, path: &str, how: How, rights: Rights) -> Result<File, Fault> {
    let open = directory::OpenRequest::default()
        .with_path(Text(path))
        .with_how(how)
        .with_rights(rights);
    let (mut buffer, mut slot) = ([0; MAX_MESSAGE], 0);
    let request = directory::Request::Open(open);
    let opened: directory::OpenResponse = ask(directory, &request, &mut buffer, &mut slot)?;
    Ok(File(opened.file.raw()))
}

/// Opens the directory at `path` below the `directory` of a channel, or that
/// one again if `path` is empty.
pub fn enter(directory: u64, path: &str, rights: Rights) -> Result<Directory, Fault> {
    let enter = directory::EnterRequest::default()
        .with_path(Text(path))
        .with_rights(rights);
    let (mut buffer, mut slot) = ([0; MAX_MESSAGE], 0);
    let request = directory::Request::Enter(enter);
    let entered: directory::EnterResponse = ask(directory, &request, &mut buffer, &mut slot)?;
    Ok(Directory(entered.directory.raw()))
}

/// What is at `path` below the `directory` of a channel, or that directory
/// if it is empty.
pub fn about(directory: u64, path: &str) -> Result<About, Fault> {
    let about = directory::AboutRequest::default().with_path(Text(path));
    let (mut buffer, mut slot) = ([0; MAX_MESSAGE], 0);
    let request = directory::Request::About(about);
    let told: directory::AboutResponse = ask(directory, &request, &mut buffer, &mut slot)?;
    Ok(told.about)
}

/// Makes a directory.
pub fn make(directory: u64, path: &str) -> Result<(), Fault> {
    let make = directory::MakeRequest::default().with_path(Text(path));
    done(directory, &directory::Request::Make(make))
}

/// Removes a file or an empty directory, whichever `kind` says.
pub fn remove(directory: u64, path: &str, kind: Kind) -> Result<(), Fault> {
    let remove = directory::RemoveRequest::default()
        .with_path(Text(path))
        .with_kind(kind);
    done(directory, &directory::Request::Remove(remove))
}

/// Removes a file or an empty directory, whichever is at `path`.
pub fn remove_any(directory: u64, path: &str) -> Result<(), Fault> {
    either(|kind| remove(directory, path, kind))
}

/// Calls `remove` with the kind of what is to go. A file is tried first, as
/// what is damaged is one.
pub(super) fn either(remove: impl Fn(Kind) -> Result<(), Fault>) -> Result<(), Fault> {
    let is_directory = Refusal::Directory(directory::Failure::IsDirectory);
    match remove(Kind::File) {
        Err(fault) if fault == Fault::Failed(is_directory) => remove(Kind::Directory),
        removed => removed,
    }
}

/// Moves what is at `path` to `to`, over a file there only if `replace`.
pub fn move_to(directory: u64, path: &str, to: &str, replace: bool) -> Result<(), Fault> {
    let moved = directory::MoveToRequest::default()
        .with_path(Text(path))
        .with_to(Text(to))
        .with_replace(replace);
    done(directory, &directory::Request::MoveTo(moved))
}

/// Puts a new file at `path` that holds `data`, or `data` in place of what the
/// file there holds unless `is_new`, which fails if there is one. When it
/// fails, or the power is lost, all is as it was or done whole.
pub fn put(directory: u64, path: &str, data: &[u8], is_new: bool) -> Result<(), Fault> {
    let fresh = if is_new { How::FRESH.0 } else { 0 };
    let how = How(How::MAKE.0 | How::ASIDE.0 | fresh);
    let file = open(directory, path, how, Rights::WRITE)?;
    file.write_all(Some(0), data)?;
    file.place()
}

impl Directory {
    /// Its channel, which closes with it.
    #[must_use]
    pub const fn channel(&self) -> u64 {
        self.0
    }

    /// Calls `each` with what is in it, up to `most`, past which it fails with
    /// [`Error::NoMemory`]. The order is the service's own.
    pub fn each(&self, most: usize, mut each: impl FnMut(&Entry<'_>)) -> Result<(), Fault> {
        paged(most, |after| {
            let next = directory::ListRequest::default().with_after(Text(after));
            let (mut buffer, mut slot) = ([0; MAX_MESSAGE], 0);
            let request = directory::Request::List(next);
            let page: directory::ListResponse<'_> = ask(self.0, &request, &mut buffer, &mut slot)?;
            let entries = page.entries.as_slice();
            entries.iter().for_each(&mut each);
            Ok(Page {
                told: entries.len(),
                last: entries.last().map(|entry| String::from(entry.name.0)),
                more: page.more,
            })
        })
    }
}

/// How many names a page of a directory told, the last of them, and whether
/// more follow.
pub(super) struct Page {
    pub told: usize,
    pub last: Option<String>,
    pub more: bool,
}

/// Takes every page of a directory, each after the last name of the one
/// before. It fails past `most` names, and when more follow a page with none,
/// so that a listing always ends.
pub(super) fn paged(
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

impl File {
    fn ask<'b, T: Wire<'b>>(
        &self,
        request: &open_file::Request<'_>,
        (buffer, slot): (&'b mut [u8; MAX_MESSAGE], &'b mut u64),
    ) -> Result<T, Fault> {
        protocol::ask(
            self.0,
            patience::FILES,
            |call, bytes, handles| request.encode(call, open_file::SINCE, bytes, handles),
            (buffer, slot),
            open_file::SINCE,
            |code| open_file::Failure::from_value(code).map(Refusal::File),
        )
    }

    /// Sends a request whose answer holds nothing.
    fn done(&self, request: &open_file::Request<'_>) -> Result<(), Fault> {
        self.ask::<open_file::SyncResponse>(request, (&mut [0; MAX_MESSAGE], &mut 0))
            .map(drop)
    }

    /// Its size, when it changed last and which of its versions it is.
    pub fn about(&self) -> Result<open_file::AboutResponse, Fault> {
        let request = open_file::Request::About(open_file::AboutRequest::default());
        self.ask(&request, (&mut [0; MAX_MESSAGE], &mut 0))
    }

    /// Appends to `out` the bytes from `offset` on, as many as one message
    /// carries, and returns how many; 0 means the end.
    pub fn read(&self, offset: u64, out: &mut Vec<u8>) -> Result<usize, Fault> {
        let read = open_file::ReadRequest::default()
            .with_offset(offset)
            .with_most(u32::MAX);
        let (mut buffer, mut slot) = ([0; MAX_MESSAGE], 0);
        let request = open_file::Request::Read(read);
        let read: open_file::ReadResponse<'_> = self.ask(&request, (&mut buffer, &mut slot))?;
        out.extend_from_slice(read.data.0);
        Ok(read.data.0.len())
    }

    /// All that it holds, up to `most` bytes, past which it fails with
    /// [`Error::NoMemory`].
    pub fn whole(&self, most: usize) -> Result<Vec<u8>, Fault> {
        whole(
            most,
            || Ok(self.about()?.version),
            |offset, out| self.read(offset, out),
        )
    }

    /// Writes `data` at `offset`, or at the end if `None`. One that fails
    /// leaves a part of it written.
    pub fn write_all(&self, mut offset: Option<u64>, data: &[u8]) -> Result<(), Fault> {
        for chunk in data.chunks(open_file::MAX_DATA) {
            let write = open_file::WriteRequest::default()
                .with_offset(offset)
                .with_data(Bytes(chunk));
            let request = open_file::Request::Write(write);
            self.ask::<open_file::WriteResponse>(&request, (&mut [0; MAX_MESSAGE], &mut 0))?;
            offset = offset.map(|offset| offset.saturating_add(chunk.len() as u64));
        }
        Ok(())
    }

    /// Returns once all that was written to it before is on the disk.
    pub fn sync(&self) -> Result<(), Fault> {
        self.done(&open_file::Request::Sync(open_file::SyncRequest::default()))
    }

    /// Puts the bytes of a file opened with [`How::ASIDE`] in their place, and
    /// returns once they are on the disk.
    pub fn place(&self) -> Result<(), Fault> {
        let place = open_file::PlaceRequest::default().with_durable(true);
        self.done(&open_file::Request::Place(place))
    }
}

/// How many times [`whole`] tries to read a file that another program puts new
/// bytes in the place of meanwhile.
const TRIES: usize = 4;

/// Up to `most` bytes of a file, all of the same `version`. `read` appends what
/// the file holds from an offset on, and nothing at its end.
pub(super) fn whole(
    most: usize,
    version: impl Fn() -> Result<u64, Fault>,
    read: impl Fn(u64, &mut Vec<u8>) -> Result<usize, Fault>,
) -> Result<Vec<u8>, Fault> {
    for _ in 0..TRIES {
        let before = version()?;
        let mut bytes = Vec::new();
        while bytes.len() <= most && read(bytes.len() as u64, &mut bytes)? > 0 {}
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
