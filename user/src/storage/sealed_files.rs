//! The accounts' encrypted files, as the sealed protocol of the files service
//! answers `users`.
//!
//! Attack: `mutants user/src/storage/sealed_files.rs`

use alloc::vec::Vec;

use adkos_fs::v7::Block;
use adkos_fs::v7::extents::Owner;
use adkos_fs::v7::inode::FILE_KEY;
use adkos_protocols::sealed::{
    AnchorRequest, CreateRequest, Failure as Refusal, File, FindRequest, FindResponse,
    HeadersRequest, HeadersResponse, ListRequest, ListResponse, MakeRequest, NextRequest,
    NextResponse, OpenRequest, OpenResponse, ReadRequest, ReadResponse, RemoveRequest,
    RemoveResponse, RenameRequest, ReplaceHeaderRequest, Request, WriteRequest, WrittenRequest,
    WrittenResponse,
};
use adkos_vault::account::NO_MEMORY;
use adkos_vault::home::{Keyed, MOVED_ON, Store};
use adkos_wire::{Bytes, Handle, Text};

use super::{EXISTS, Failure, NO_STORAGE, NOT_FOUND, SealedFault, Service, Storage};
use crate::protocol::Fault;
use crate::{Error, MAX_MESSAGE, account};

/// Why a call failed, as `users` says it.
fn reason(fault: SealedFault) -> Failure {
    match fault {
        Fault::Failed(Refusal::NotFound) => NOT_FOUND,
        Fault::Failed(Refusal::Exists) => EXISTS,
        Fault::Failed(Refusal::MovedOn) => MOVED_ON,
        Fault::Failed(Refusal::Device) => "storage device",
        Fault::Failed(Refusal::Corrupt) => "storage corrupt",
        Fault::Failed(Refusal::Full | Refusal::TooLarge) => "storage full",
        Fault::Failed(_) | Fault::Status(_) => "storage",
        Fault::Channel(Error::NoMemory) => NO_MEMORY,
        Fault::Channel(_) => NO_STORAGE,
    }
}

const fn owner(file: File) -> Owner {
    Owner {
        inode: file.inode,
        generation: file.generation,
    }
}

fn named(file: Owner) -> File {
    File::default()
        .with_inode(file.inode)
        .with_generation(file.generation)
}

/// A file as the service answered it, whose key has one length.
fn keyed(file: File, key: &[u8]) -> Result<Keyed, Failure> {
    let key = key.try_into().map_err(|_| "storage corrupt")?;
    Ok((owner(file), key))
}

impl<F: Service> Storage<F> {
    /// Asks for `request`, whose answer says nothing more.
    fn done(&self, request: &Request<'_>) -> Result<(), SealedFault> {
        let (mut buffer, mut slot) = ([0; MAX_MESSAGE], 0);
        let done = self
            .0
            .ask::<RemoveResponse>(request, (&mut buffer, &mut slot));
        done.map(drop)
    }

    /// The names on the first page of `directory`, and whether more follow.
    fn first_names(&self, directory: Owner) -> Result<(Vec<Vec<u8>>, bool), Failure> {
        let (mut buffer, mut slot) = ([0; MAX_MESSAGE], 0);
        let request = Request::List(ListRequest::default().with_directory(named(directory)));
        let answer = self.0.ask(&request, (&mut buffer, &mut slot));
        let page: ListResponse<'_> = answer.map_err(reason)?;
        let names = page.entries.as_slice().iter();
        let names = names.map(|entry| Vec::from(entry.name.0)).collect();
        Ok((names, page.more))
    }

    /// Whether the volume changed since it last recorded an epoch.
    pub(super) fn written(&self) -> Result<bool, Failure> {
        let (mut buffer, mut slot) = ([0; MAX_MESSAGE], 0);
        let request = Request::Written(WrittenRequest::default());
        let answer = self.0.ask(&request, (&mut buffer, &mut slot));
        let answer: WrittenResponse = answer.map_err(reason)?;
        Ok(answer.written)
    }

    /// Records `epoch` in the volume.
    pub(super) fn anchor(&self, epoch: u64) -> Result<(), Failure> {
        let anchor = AnchorRequest::default().with_epoch(epoch);
        self.done(&Request::Anchor(anchor)).map_err(reason)
    }

    /// The copies of the volume's header on the disk, and the bytes of its
    /// partition.
    pub(super) fn held_headers(&self) -> Result<([Vec<u8>; 2], u64), Failure> {
        let (mut buffer, mut slot) = ([0; MAX_MESSAGE], 0);
        let request = Request::Headers(HeadersRequest::default());
        let answer = self.0.ask(&request, (&mut buffer, &mut slot));
        let answer: HeadersResponse = answer.map_err(reason)?;
        let copies = self
            .0
            .take(answer.copies.raw(), [answer.first, answer.second])
            .ok_or(NO_MEMORY)?;
        Ok((copies, answer.partition))
    }

    /// Has `files` put `header` in place of the volume's, first over the copy
    /// at `place`.
    pub(super) fn store_header(&self, place: u8, header: &[u8]) -> Result<(), Failure> {
        let length = u32::try_from(header.len()).map_err(|_| "too large")?;
        let lent = self.0.lend([header, &[]]).ok_or(NO_MEMORY)?;
        let request = ReplaceHeaderRequest::default()
            .with_header(Handle::new(lent))
            .with_length(length)
            .with_place(place);
        let done = self.done(&Request::ReplaceHeader(request)).map_err(reason);
        done.inspect_err(|_| self.0.release(lent))
    }

    /// Removes every file in the directory with a key at `path`, which may be
    /// gone already, after a removal cut short.
    pub(super) fn empty_sealed(&self, path: &str) -> Result<(), Failure> {
        let directory = match self.open(path) {
            Err(NOT_FOUND) => return Ok(()),
            opened => opened?.0,
        };
        let first = || self.first_names(directory);
        let remove = |name: &Vec<u8>| Store::remove(self, directory, name);
        if account::remove_all(first, remove)? {
            Ok(())
        } else {
            Err("storage")
        }
    }
}

impl<F: Service> Store for Storage<F> {
    fn open(&self, path: &str) -> Result<Keyed, Failure> {
        let (mut buffer, mut slot) = ([0; MAX_MESSAGE], 0);
        let request = Request::Open(OpenRequest::default().with_path(Text(path)));
        let answer = self.0.ask(&request, (&mut buffer, &mut slot));
        let opened: OpenResponse<'_> = answer.map_err(reason)?;
        keyed(opened.directory, opened.key.0)
    }

    fn next(&self) -> Result<Owner, Failure> {
        let (mut buffer, mut slot) = ([0; MAX_MESSAGE], 0);
        let request = Request::Next(NextRequest::default());
        let answer = self.0.ask(&request, (&mut buffer, &mut slot));
        let next: NextResponse = answer.map_err(reason)?;
        Ok(owner(next.file))
    }

    fn make(&self, path: &str, file: Owner, key: &[u8; FILE_KEY]) -> Result<(), Failure> {
        let make = MakeRequest::default()
            .with_path(Text(path))
            .with_file(named(file))
            .with_key(Bytes(key));
        self.done(&Request::Make(make)).map_err(reason)
    }

    fn find(&self, directory: Owner, name: &[u8]) -> Result<(Keyed, u64), Failure> {
        let (mut buffer, mut slot) = ([0; MAX_MESSAGE], 0);
        let find = FindRequest::default()
            .with_directory(named(directory))
            .with_name(Bytes(name));
        let answer = self.0.ask(&Request::Find(find), (&mut buffer, &mut slot));
        let found: FindResponse<'_> = answer.map_err(reason)?;
        Ok((keyed(found.file, found.key.0)?, found.size))
    }

    fn create(
        &self,
        (directory, name): (Owner, &[u8]),
        file: Owner,
        key: &[u8; FILE_KEY],
    ) -> Result<(), Failure> {
        let create = CreateRequest::default()
            .with_directory(named(directory))
            .with_name(Bytes(name))
            .with_file(named(file))
            .with_key(Bytes(key));
        self.done(&Request::Create(create)).map_err(reason)
    }

    fn read(&self, file: Owner, block: &mut Block) -> Result<bool, Failure> {
        let (mut buffer, mut slot) = ([0; MAX_MESSAGE], 0);
        let answer = self.0.lend_block(block, |memory| {
            let read = ReadRequest::default()
                .with_file(named(file))
                .with_most(1)
                .with_into(Handle::new(memory));
            self.0
                .ask::<ReadResponse>(&Request::Read(read), (&mut buffer, &mut slot))
        });
        answer.map(|read| read.there == 1).map_err(reason)
    }

    fn write(&self, file: Owner, block: &Block, size: u64) -> Result<(), Failure> {
        let written = self.0.lend_block(&mut { *block }, |memory| {
            let write = WriteRequest::default()
                .with_file(named(file))
                .with_blocks(1)
                .with_from(Some(Handle::new(memory)))
                .with_size(size);
            self.done(&Request::Write(write))
        });
        written.map_err(reason)
    }

    fn remove(&self, directory: Owner, name: &[u8]) -> Result<(), Failure> {
        let remove = RemoveRequest::default()
            .with_directory(named(directory))
            .with_name(Bytes(name));
        self.done(&Request::Remove(remove)).map_err(reason)
    }

    fn rename(&self, directory: Owner, name: &[u8], new: &[u8]) -> Result<(), Failure> {
        let rename = RenameRequest::default()
            .with_directory(named(directory))
            .with_name(Bytes(name))
            .with_to(named(directory))
            .with_new(Bytes(new));
        self.done(&Request::Rename(rename)).map_err(reason)
    }
}

#[cfg(test)]
mod tests;
