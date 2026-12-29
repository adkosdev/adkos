//! The file protocol, served by `files` over an `adkfs` volume.
//!
//! Attack: `fuzz serve_file`

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use adkos_fs::v7::extents::Owner;
use adkos_fs::v7::files::Files;
use adkos_fs::v7::inode::{Inode, Kind};
use adkos_fs::v7::volume::{Device, Error};
use adkos_fs::v7::{BLOCK, Refused};
use adkos_protocols::file::{
    self, Failure, GetRequest, ListRequest, MapRequest, NewDirectoryRequest, NewRequest,
    RemoveRequest, RenameRequest, Request, SetRequest, WriteRequest,
};
use unicode_normalization::is_nfc;

/// The users service's private tree, which only its own channel reaches.
pub const PRIVATE: &str = "users";

/// The date of every change: none, until a clock is served.
pub const NO_DATE: u64 = 0;

/// How many blocks `map` reads at once, since each read looks the file up again.
const COPY_BLOCKS: usize = 16;

/// The path every request names first; empty for a method of a later
/// level that this code does not know.
#[must_use]
pub fn path<'r>(request: &Request<'r>) -> &'r str {
    match *request {
        Request::List(ListRequest { path, .. })
        | Request::Get(GetRequest { path, .. })
        | Request::New(NewRequest { path, .. })
        | Request::NewDirectory(NewDirectoryRequest { path, .. })
        | Request::Set(SetRequest { path, .. })
        | Request::Remove(RemoveRequest { path, .. })
        | Request::Rename(RenameRequest { path, .. })
        | Request::Write(WriteRequest { path, .. })
        | Request::Map(MapRequest { path, .. }) => path.0,
        _ => "",
    }
}

/// Shared memory that readers lend with `map` for a copy of a file.
pub trait LentMemory {
    /// Writes `bytes` at `offset` of the memory `into`; false when they do not fit.
    fn write(&mut self, into: u64, offset: u64, bytes: &[u8]) -> bool;
}

/// A listed entry, its name copied out of the file system.
pub type Listed = (String, file::Kind, u64);

/// A reply to a file request, with the handle it lends, if any.
#[derive(Debug, Clone, Copy)]
pub enum Reply<'a> {
    Done,
    List(&'a [Listed], bool),
    Get(&'a [u8]),
    /// The size of the file copied, maybe only in part, into lent memory.
    Map(u64),
    Failed(Failure),
    /// A method of a later level that this code does not serve.
    Unknown,
}

/// Answers `request`; `owner` says it came from the users service.
pub fn answer<'a, D: Device>(
    files: &mut Files<D>,
    lent: &mut impl LentMemory,
    owner: bool,
    request: &Request<'_>,
    data: &'a mut [u8; file::MAX_DATA],
    listed: &'a mut Vec<Listed>,
) -> Reply<'a> {
    let path = path(request);
    let renames_out =
        matches!(request, Request::Rename(rename) if private(rename.to.0) != private(path));
    if private(path) != owner || renames_out {
        return Reply::Failed(Failure::Denied);
    }
    let result = match request {
        Request::Map(map) => copy(files, path, (lent, map.into.raw())).map(Reply::Map),
        Request::List(list) => {
            self::list(files, path, list.start, listed).map(|more| Reply::List(listed, more))
        }
        Request::Get(get) => read(files, path, get.offset, data).and_then(|len| {
            data.get(..len)
                .map(Reply::Get)
                .ok_or(Error::Refused(Refused::Corrupt))
        }),
        Request::New(_) => create(files, path, Kind::File).map(|()| Reply::Done),
        Request::NewDirectory(_) => create(files, path, Kind::Directory).map(|()| Reply::Done),
        Request::Set(set) => set_file(files, path, set.data.0).map(|()| Reply::Done),
        Request::Write(write) => {
            write_at(files, path, write.offset, write.data.0).map(|()| Reply::Done)
        }
        Request::Remove(_) => files.remove(path, NO_DATE).map(|()| Reply::Done),
        Request::Rename(rename) => move_to(files, path, rename.to.0).map(|()| Reply::Done),
        _ => Ok(Reply::Unknown),
    };
    result.unwrap_or_else(|error| Reply::Failed(failure(error)))
}

pub(crate) const fn failure(error: Error) -> Failure {
    match error {
        Error::Device => Failure::Device,
        Error::Refused(_) => Failure::Corrupt,
        Error::NotFound => Failure::NotFound,
        Error::Exists | Error::OtherHandle => Failure::Exists,
        Error::NotEmpty => Failure::NotEmpty,
        Error::Full | Error::TooManyAside => Failure::Full,
        Error::BadName => Failure::BadName,
        Error::NotDirectory => Failure::NotDirectory,
        Error::IsDirectory => Failure::IsDirectory,
        Error::TooLarge => Failure::TooLarge,
        Error::ReadOnly => Failure::OnlyRead,
        Error::WrongContent => Failure::Denied,
    }
}

/// Whether `path` is inside the users service's private tree.
pub(crate) fn private(path: &str) -> bool {
    path.split('/').find(|part| !part.is_empty()) == Some(PRIVATE)
}

/// Refuses a new name that is easy to mistake for another: one that starts or
/// ends with white space, or is not in Unicode normalization form C.
pub(crate) fn check_new(path: &str) -> Result<(), Error> {
    let name = last_name(path);
    if name.trim() == name && is_nfc(name) {
        Ok(())
    } else {
        Err(Error::BadName)
    }
}

pub(crate) fn last_name(path: &str) -> &str {
    let path = path.trim_end_matches('/');
    path.rsplit('/').next().unwrap_or(path)
}

/// Moves `path` to `to`, which may keep a name that would be refused as new.
fn move_to<D: Device>(files: &mut Files<D>, path: &str, to: &str) -> Result<(), Error> {
    if last_name(to) != last_name(path) {
        check_new(to)?;
    }
    files.rename(path, to, NO_DATE)
}

/// Makes an empty file or directory at `path`.
fn create<D: Device>(files: &mut Files<D>, path: &str, kind: Kind) -> Result<(), Error> {
    check_new(path)?;
    files.create(path, kind, NO_DATE).map(drop)
}

/// Up to `MAX_ENTRIES` entries from `start` on into `listed`; whether more follow.
fn list<D: Device>(
    files: &mut Files<D>,
    path: &str,
    start: u32,
    listed: &mut Vec<Listed>,
) -> Result<bool, Error> {
    listed.clear();
    let (owner, inode) = files.lookup(path)?;
    if inode.kind != Kind::Directory {
        let name = path.rsplit('/').next().unwrap_or(path);
        listed.push((String::from(name), file::Kind::File, inode.size));
        return Ok(false);
    }
    let start = usize::try_from(start).unwrap_or(usize::MAX);
    let entries = files.list(owner, start, file::MAX_ENTRIES + 1)?;
    listed.extend(entries.iter().take(file::MAX_ENTRIES).map(shown));
    Ok(entries.len() > file::MAX_ENTRIES)
}

/// An entry of a directory as the protocol gives it. One whose inode is damaged
/// shows as an empty file, so it does not hide the others.
fn shown(entry: &adkos_fs::v7::files::Listed) -> Listed {
    let kind = if entry.kind == Some(Kind::Directory) {
        file::Kind::Directory
    } else {
        file::Kind::File
    };
    let name = String::from_utf8_lossy(&entry.name).into_owned();
    (name, kind, entry.size)
}

/// The file at `path`, which must reach `offset`.
fn reaching<D: Device>(
    files: &mut Files<D>,
    path: &str,
    offset: u64,
) -> Result<(Owner, Inode), Error> {
    let (owner, inode) = files.lookup(path)?;
    if inode.kind == Kind::Directory {
        return Err(Error::IsDirectory);
    }
    if offset > inode.size {
        return Err(Error::TooLarge);
    }
    Ok((owner, inode))
}

fn read<D: Device>(
    files: &mut Files<D>,
    path: &str,
    offset: u64,
    data: &mut [u8],
) -> Result<usize, Error> {
    let (owner, _) = reaching(files, path, offset)?;
    files.read(owner, offset, data)
}

/// Copies the file at `path` into lent memory as far as it fits, and returns
/// its size. Where a read fails it goes on one block at a time, so damage past
/// the first block that does not fit does no harm.
fn copy<D: Device>(
    files: &mut Files<D>,
    path: &str,
    (lent, into): (&mut impl LentMemory, u64),
) -> Result<u64, Error> {
    let (owner, inode) = reaching(files, path, 0)?;
    let mut buffer = vec![[0; BLOCK]; COPY_BLOCKS];
    let mut offset = 0;
    loop {
        let read = match files.read(owner, offset, buffer.as_flattened_mut()) {
            Ok(read) => read,
            Err(_) => files.read(owner, offset, buffer.first_mut().ok_or(Error::Full)?)?,
        };
        if read == 0 {
            return Ok(inode.size);
        }
        for bytes in buffer
            .as_flattened()
            .get(..read)
            .unwrap_or_default()
            .chunks(BLOCK)
        {
            if !lent.write(into, offset, bytes) {
                return Ok(inode.size);
            }
            offset = offset.saturating_add(bytes.len() as u64);
        }
    }
}

fn set_file<D: Device>(files: &mut Files<D>, path: &str, data: &[u8]) -> Result<(), Error> {
    match files.lookup(path) {
        Ok((owner, _)) => files.replace(owner, data, NO_DATE),
        Err(Error::NotFound) => {
            check_new(path)?;
            files.create_with(path, data, NO_DATE).map(drop)
        }
        Err(error) => Err(error),
    }
}

fn write_at<D: Device>(
    files: &mut Files<D>,
    path: &str,
    offset: u64,
    data: &[u8],
) -> Result<(), Error> {
    let (owner, _) = reaching(files, path, offset)?;
    files.write(owner, offset, data, NO_DATE)
}
