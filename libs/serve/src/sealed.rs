//! The sealed protocol: files and directories with a key of their own, served
//! by `files` to the users service over an `adkfs` volume.
//!
//! Attack: `fuzz serve_sealed`

use alloc::vec;

use adkos_fs::v7::extents::Owner;
use adkos_fs::v7::files::Files;
use adkos_fs::v7::inode::{FILE_KEY, Inode, Kind};
use adkos_fs::v7::volume::{Device, Error};
use adkos_fs::v7::{BLOCK, Block};
use adkos_protocols::sealed::{
    self, AnchorResponse, CreateRequest, CreateResponse, Failure, File, FindRequest, FindResponse,
    ListRequest, ListResponse, MAX_BLOCKS, MAX_ENTRIES, MakeRequest, MakeResponse, NextResponse,
    OpenRequest, OpenResponse, ReadRequest, ReadResponse, RemoveRequest, RemoveResponse,
    RenameRequest, RenameResponse, Request, WriteRequest, WriteResponse, WrittenResponse,
};
use adkos_wire::{self as wire, Bytes, Header, List, Wire, status};

use crate::names::{PRIVATE, check_new};

/// Shared memory that the users service lends for whole blocks.
pub trait SealedMemory {
    /// Writes `bytes` at `offset` of the memory `into`; false when they do not fit.
    fn write(&mut self, into: u64, offset: u64, bytes: &[u8]) -> bool;

    /// Copies what `from` holds at its start into `blocks`; false when it holds
    /// less.
    fn read(&mut self, from: u64, blocks: &mut [Block]) -> bool;
}

/// Answers `request`, which came with `header` at the date `now`, into `bytes`,
/// and returns the length of the answer.
///
/// # Errors
///
/// When `bytes` has no room for the answer.
pub fn answer<D: Device>(
    files: &mut Files<D>,
    lent: &mut impl SealedMemory,
    (header, request, now): (&Header, &Request<'_>, u64),
    answer: (u32, &mut [u8]),
) -> Result<usize, wire::Error> {
    let mut listed = vec![];
    match request {
        Request::Open(open) => {
            let found = opened(files, open);
            let response = found.as_ref().map(|(file, inode)| {
                OpenResponse::default()
                    .with_directory(shown(*file))
                    .with_key(Bytes(&inode.key))
            });
            reply(
                header,
                response.as_ref().map_err(|failure| *failure),
                answer,
            )
        }
        Request::Make(make) => {
            let done = made(files, make, now).map(|()| MakeResponse::default());
            reply(header, done.as_ref(), answer)
        }
        Request::Next(_) => {
            let next = files.next_owner().map_err(failure);
            let response = next.map(|file| NextResponse::default().with_file(shown(file)));
            reply(header, response.as_ref(), answer)
        }
        Request::Find(find) => {
            let found = found(files, find);
            let response = found.as_ref().map(|(file, inode)| {
                FindResponse::default()
                    .with_file(shown(*file))
                    .with_kind(kind(inode.kind))
                    .with_size(inode.size)
                    .with_key(Bytes(&inode.key))
            });
            reply(
                header,
                response.as_ref().map_err(|failure| *failure),
                answer,
            )
        }
        Request::List(list) => reply(header, entries(files, list, &mut listed).as_ref(), answer),
        Request::Create(create) => {
            let done = created(files, create, now).map(|()| CreateResponse::default());
            reply(header, done.as_ref(), answer)
        }
        Request::Read(read) => reply(header, copied(files, lent, read).as_ref(), answer),
        Request::Write(write) => {
            let done = written(files, lent, write, now).map(|()| WriteResponse::default());
            reply(header, done.as_ref(), answer)
        }
        Request::Remove(remove) => {
            let done = removed(files, remove, now).map(|()| RemoveResponse::default());
            reply(header, done.as_ref(), answer)
        }
        Request::Rename(rename) => {
            let done = renamed(files, rename, now).map(|()| RenameResponse::default());
            reply(header, done.as_ref(), answer)
        }
        Request::Written(_) => {
            let response = WrittenResponse::default().with_written(files.is_written());
            reply(header, Ok(&response), answer)
        }
        Request::Anchor(anchor) => {
            let done = anchored(files, anchor.epoch).map(|()| AnchorResponse::default());
            reply(header, done.as_ref(), answer)
        }
        _ => {
            let unknown = Err::<&u32, _>(status::UNKNOWN_METHOD);
            let (level, bytes) = answer;
            wire::answer(header, unknown, level, bytes, &mut []).map(|(len, _)| len)
        }
    }
}

fn reply<'v, T: Wire<'v>>(
    request: &Header,
    result: Result<&T, &Failure>,
    (level, bytes): (u32, &mut [u8]),
) -> Result<usize, wire::Error> {
    let result = result.map_err(|failure| failure.value());
    wire::answer(request, result, level, bytes, &mut []).map(|(len, _)| len)
}

pub(crate) const fn failure(error: Error) -> Failure {
    match error {
        Error::Device => Failure::Device,
        Error::Refused(_) => Failure::Corrupt,
        Error::NotFound => Failure::NotFound,
        Error::Exists => Failure::Exists,
        Error::NotEmpty => Failure::NotEmpty,
        Error::Full | Error::TooManyAside => Failure::Full,
        Error::BadName => Failure::BadName,
        Error::NotDirectory => Failure::NotDirectory,
        Error::IsDirectory => Failure::IsDirectory,
        Error::TooLarge => Failure::TooLarge,
        Error::ReadOnly | Error::WrongContent => Failure::Denied,
        Error::OtherHandle => Failure::MovedOn,
    }
}

/// A [`failure`], where the only wrong content is a wrong `argument`: the file
/// named has a key.
fn failure_for(argument: Failure) -> impl Fn(Error) -> Failure {
    move |error| match error {
        Error::WrongContent => argument,
        error => failure(error),
    }
}

fn shown(file: Owner) -> File {
    File::default()
        .with_inode(file.inode)
        .with_generation(file.generation)
}

const fn asked(file: File) -> Owner {
    Owner {
        inode: file.inode,
        generation: file.generation,
    }
}

const fn kind(kind: Kind) -> sealed::Kind {
    match kind {
        Kind::Directory => sealed::Kind::Directory,
        _ => sealed::Kind::File,
    }
}

/// The key as it was wrapped, which has one length.
fn key(bytes: Bytes<'_, { sealed::KEY }>) -> Result<[u8; FILE_KEY], Failure> {
    bytes.0.try_into().map_err(|_| Failure::BadKey)
}

/// The file that `file` names, which must have a key of its own: a number is no
/// proof of a right to what the shell keeps.
fn with_key<D: Device>(files: &mut Files<D>, file: File) -> Result<Owner, Failure> {
    let owner = asked(file);
    if files.open(owner).map_err(failure)?.has_key() {
        Ok(owner)
    } else {
        Err(Failure::Denied)
    }
}

/// Whether `path` is inside the users service's private tree.
fn private(path: &str) -> bool {
    path.split('/').find(|part| !part.is_empty()) == Some(PRIVATE)
}

fn opened<D: Device>(
    files: &mut Files<D>,
    request: &OpenRequest<'_>,
) -> Result<(Owner, Inode), Failure> {
    if !private(request.path.0) {
        return Err(Failure::Denied);
    }
    let (owner, inode) = files.lookup(request.path.0).map_err(failure)?;
    match (inode.kind, inode.has_key()) {
        (_, false) => Err(Failure::Denied),
        (Kind::Directory, true) => Ok((owner, inode)),
        _ => Err(Failure::NotDirectory),
    }
}

fn made<D: Device>(
    files: &mut Files<D>,
    request: &MakeRequest<'_>,
    now: u64,
) -> Result<(), Failure> {
    let path = request.path.0.trim_end_matches('/');
    let name = path.rsplit('/').next().unwrap_or(path);
    let parent = path.strip_suffix(name).unwrap_or_default();
    if !private(parent) {
        return Err(Failure::Denied);
    }
    check_new(name).map_err(failure)?;
    let (parent, inode) = files.lookup(parent).map_err(failure)?;
    if inode.has_key() {
        return Err(Failure::Denied);
    }
    let promised = (asked(request.file), key(request.key)?);
    let place = (parent, name.as_bytes());
    let made = files.create_with_key(place, Kind::Directory, promised, now);
    made.map_err(failure_for(Failure::BadKey))
}

fn found<D: Device>(
    files: &mut Files<D>,
    request: &FindRequest<'_>,
) -> Result<(Owner, Inode), Failure> {
    let directory = with_key(files, request.directory)?;
    files.lookup_in(directory, request.name.0).map_err(failure)
}

/// Up to `MAX_ENTRIES` entries. One whose inode is damaged shows as an empty
/// file, so it does not hide the others.
fn entries<'l, D: Device>(
    files: &mut Files<D>,
    request: &ListRequest,
    listed: &'l mut vec::Vec<adkos_fs::v7::files::Listed>,
) -> Result<ListResponse<'l>, Failure> {
    let directory = with_key(files, request.directory)?;
    let start = usize::try_from(request.start).unwrap_or(usize::MAX);
    *listed = files
        .list(directory, start, MAX_ENTRIES + 1)
        .map_err(failure)?;
    let mut entries = List::default();
    for entry in listed.iter().take(MAX_ENTRIES) {
        let shown = sealed::Entry::default()
            .with_name(Bytes(&entry.name))
            .with_kind(entry.kind.map_or(sealed::Kind::File, kind))
            .with_size(entry.size);
        entries.push(shown).map_err(|_| Failure::TooLarge)?;
    }
    Ok(ListResponse::default()
        .with_entries(entries)
        .with_more(listed.len() > MAX_ENTRIES))
}

fn created<D: Device>(
    files: &mut Files<D>,
    request: &CreateRequest<'_>,
    now: u64,
) -> Result<(), Failure> {
    let place = (with_key(files, request.directory)?, request.name.0);
    let kind = match request.kind {
        sealed::Kind::File => Kind::File,
        sealed::Kind::Directory => Kind::Directory,
        _ => return Err(Failure::BadName),
    };
    let promised = (asked(request.file), key(request.key)?);
    let created = files.create_with_key(place, kind, promised, now);
    created.map_err(failure_for(Failure::BadKey))
}

fn copied<D: Device>(
    files: &mut Files<D>,
    lent: &mut impl SealedMemory,
    request: &ReadRequest,
) -> Result<ReadResponse, Failure> {
    let file = with_key(files, request.file)?;
    let most = usize::try_from(request.most).map_or(MAX_BLOCKS, |most| most.min(MAX_BLOCKS));
    let blocks = files
        .read_encrypted(file, request.first, most)
        .map_err(failure)?;
    let (mut there, mut bit, mut offset) = (0_u64, 1_u64, 0_u64);
    for block in &blocks {
        if let Some(block) = block {
            if !lent.write(request.into.raw(), offset, block) {
                return Err(Failure::BadMemory);
            }
            there |= bit;
        }
        bit = bit.wrapping_shl(1);
        offset = offset.saturating_add(BLOCK as u64);
    }
    let count = u32::try_from(blocks.len()).map_err(|_| Failure::TooLarge)?;
    Ok(ReadResponse::default().with_blocks(count).with_there(there))
}

fn written<D: Device>(
    files: &mut Files<D>,
    lent: &mut impl SealedMemory,
    request: &WriteRequest,
    now: u64,
) -> Result<(), Failure> {
    let file = with_key(files, request.file)?;
    let count = usize::try_from(request.blocks)
        .ok()
        .filter(|count| *count <= MAX_BLOCKS)
        .ok_or(Failure::TooLarge)?;
    let mut blocks = vec![[0; BLOCK]; count];
    if count > 0 {
        let from = request.from.ok_or(Failure::BadMemory)?;
        if !lent.read(from.raw(), &mut blocks) {
            return Err(Failure::BadMemory);
        }
    }
    let written = files.write_encrypted(file, request.first, &blocks, request.size, now);
    written.map_err(failure_for(Failure::BadRange))
}

fn removed<D: Device>(
    files: &mut Files<D>,
    request: &RemoveRequest<'_>,
    now: u64,
) -> Result<(), Failure> {
    let directory = with_key(files, request.directory)?;
    let removed = files.remove_in(directory, request.name.0, now);
    removed.map_err(failure)
}

fn renamed<D: Device>(
    files: &mut Files<D>,
    request: &RenameRequest<'_>,
    now: u64,
) -> Result<(), Failure> {
    let from = (with_key(files, request.directory)?, request.name.0);
    let to = (with_key(files, request.to)?, request.new.0);
    let renamed = files.rename_in(from, to, now);
    renamed.map_err(failure)
}

/// Records `epoch`, which never goes back.
fn anchored<D: Device>(files: &mut Files<D>, epoch: u64) -> Result<(), Failure> {
    let recorded = *files.superblock().map_err(failure)?;
    if epoch < recorded.epoch {
        return Err(Failure::BadEpoch);
    }
    let done = files.record_boot(epoch, recorded.header_generation);
    done.map_err(failure)
}
