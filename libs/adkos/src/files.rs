//! Calls to the files service over `directory` and `open_file`: a program
//! opens what is below a directory that it was lent, by its path from there.
//!
//! Attack: `fuzz protocol_bytes`

use alloc::string::String;
use alloc::vec::Vec;
use core::mem::ManuallyDrop;

use adkos_protocols::{directory, open_file};
use adkos_wire::{Bytes, Handle, MAX_MESSAGE, Text, Wire};

pub use adkos_protocols::directory::{About, Entry, How, Kind, MAX_NAME, MAX_PATH, Rights};

use super::protocol::{self, patience};
use super::{PAGE, Shared, release};

pub use steps::explain;
pub(super) use steps::{Page, copied, either, paged, whole};

#[cfg(test)]
pub(super) use steps::MAX_COPIED;

mod steps;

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
    /// [`NoMemory`](super::Error::NoMemory). The order is the service's own.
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

    /// The file that `channel` is for.
    pub(super) const fn on(channel: u64) -> Self {
        Self(channel)
    }

    /// Its channel, for the caller to close.
    #[must_use]
    pub fn into_raw(self) -> u64 {
        ManuallyDrop::new(self).0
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
    /// [`NoMemory`](super::Error::NoMemory).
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

    /// Puts `data` in the place of all that it holds, and returns once that is
    /// on the disk. Nobody ever finds a part of it.
    pub fn replace(&self, data: &[u8]) -> Result<(), Fault> {
        let request = open_file::Request::Aside(open_file::AsideRequest::default());
        let (mut buffer, mut slot) = ([0; MAX_MESSAGE], 0);
        let made: open_file::AsideResponse = self.ask(&request, (&mut buffer, &mut slot))?;
        let aside = Self(made.file.raw());
        aside.write_all(Some(0), data)?;
        aside.place()
    }

    /// A copy of all that it holds, up to 1 MiB, in memory of this program's
    /// own, and its size. What is written to the file after the call does not
    /// change the copy.
    pub fn copy(&self) -> Result<(Shared, usize), Fault> {
        copied(
            || Ok(self.about()?.size),
            |pages| {
                let bytes = pages.saturating_mul(PAGE);
                let (memory, shared) = Shared::create(bytes).map_err(Fault::Channel)?;
                let read = self.read_into(memory, bytes);
                read.map(|read| (shared, read))
            },
        )
    }

    /// Fills `memory`, which it takes, with the first `most` bytes at most, and
    /// returns how many there were.
    fn read_into(&self, memory: u64, most: u64) -> Result<u64, Fault> {
        let loan = open_file::LendMemoryRequest::default().with_memory(Handle::new(memory));
        let request = open_file::Request::LendMemory(loan);
        let lent = self.ask(&request, (&mut [0; MAX_MESSAGE], &mut 0));
        let lent: open_file::LendMemoryResponse = lent.inspect_err(|_| release(memory))?;
        let read = open_file::ReadIntoRequest::default()
            .with_region(lent.region)
            .with_most(u32::try_from(most).unwrap_or(u32::MAX));
        let request = open_file::Request::ReadInto(read);
        let read = self.ask(&request, (&mut [0; MAX_MESSAGE], &mut 0));
        let back = open_file::TakeBackRequest::default().with_region(lent.region);
        self.done(&open_file::Request::TakeBack(back))?;
        read.map(|read: open_file::ReadIntoResponse| u64::from(read.read))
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
