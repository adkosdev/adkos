//! The accounts' files and the volume headers, as the files service answers
//! `users`.
//!
//! Attack: `mutants user/src/storage.rs`

use alloc::string::String;
use alloc::vec::Vec;

use adkos_fs::v7::Block;
use adkos_protocols::{directory, open_file, sealed};
use adkos_vault::account::manage::Homes;
use adkos_vault::account::{NO_MEMORY, ROOT, Store};

use adkos_wire::Wire;

use crate::client::{Client, Message};
use crate::files::{Fault, Refusal};
use crate::{Error, MAX_MESSAGE, account_desk, protocol, volume_desk};

type Failure = &'static str;

/// The most bytes of a file that are read, give or take an answer.
const LARGEST: usize = 1 << 16;
/// The most accounts that are listed; with more, `ls user` lists none.
const MAX_HOMES: usize = 1024;
const NOT_FOUND: Failure = "not found";
const EXISTS: Failure = "exists";
const FULL: Failure = "storage full";
/// The files service is gone.
const NO_STORAGE: Failure = "no storage";

/// Why a call of the sealed protocol did not succeed.
pub type SealedFault = protocol::Fault<sealed::Failure>;

/// The files service: the calls to it, and the memory lent to it.
pub trait Service: Client {
    /// All that the file at `path` holds, or `None` past `most` bytes.
    fn read(&self, path: &str, most: usize) -> Result<Option<Vec<u8>>, Fault>;
    /// Replaces the file at `path`, creating it if needed, in one step.
    fn put(&self, path: &str, data: &[u8]) -> Result<(), Fault>;
    /// Writes `data` over all that the file at `path` holds, which is as long
    /// and fits in one call. It needs no free room.
    fn write_over(&self, path: &str, data: &[u8]) -> Result<(), Fault>;
    fn new_directory(&self, path: &str) -> Result<(), Fault>;
    /// The names of the directories in the one at `path`, which holds at most
    /// `most` entries.
    fn directories(&self, path: &str, most: usize) -> Result<Vec<String>, Fault>;
    /// Removes a file or an empty directory.
    fn remove(&self, path: &str) -> Result<(), Fault>;
    /// Fails with [`Fault::Channel`] once the service ended.
    fn answers(&self) -> Result<(), Fault>;
    /// Asks for `request` of the sealed protocol, and reads its answer from the
    /// buffer.
    fn ask<'b, T: Wire<'b>>(
        &self,
        request: &sealed::Request<'_>,
        answer: (&'b mut [u8; MAX_MESSAGE], &'b mut u64),
    ) -> Result<T, SealedFault>;
    /// Runs `ask` with new memory that holds `block`, which it gives away, and
    /// copies to `block` what the memory holds then.
    fn lend_block<T>(
        &self,
        block: &mut Block,
        ask: impl FnOnce(u64) -> Result<T, SealedFault>,
    ) -> Result<T, SealedFault>;
    /// Waits for the next message of the service.
    fn wait<'b>(&self, buffer: &'b mut [u8; MAX_MESSAGE]) -> Result<Message<'b>, Error>;
    /// New shared memory with both `headers`, to give away.
    fn lend(&self, headers: [&[u8]; 2]) -> Option<u64>;
    /// The headers of `lens` bytes that `memory` holds, which it closes.
    fn take(&self, memory: u64, lens: [u32; 2]) -> Option<[Vec<u8>; 2]>;
}

/// The volume that the service `F` serves.
#[derive(Debug)]
pub struct Storage<F>(pub F);

/// Why a call failed, as `users` says it. The service does not tell a disk that
/// failed from one that holds something else than what was written.
fn reason(fault: Fault) -> Failure {
    match fault {
        Fault::Failed(
            Refusal::Directory(directory::Failure::NotFound | directory::Failure::Gone)
            | Refusal::File(open_file::Failure::Gone),
        ) => NOT_FOUND,
        Fault::Failed(
            Refusal::Directory(directory::Failure::Exists)
            | Refusal::File(open_file::Failure::Exists),
        ) => EXISTS,
        Fault::Failed(
            Refusal::Directory(directory::Failure::Failed)
            | Refusal::File(open_file::Failure::Failed),
        ) => "storage device",
        Fault::Failed(
            Refusal::Directory(directory::Failure::NoRoom)
            | Refusal::File(open_file::Failure::NoRoom | open_file::Failure::TooLarge),
        ) => FULL,
        Fault::Failed(_) | Fault::Status(_) => "storage",
        Fault::Channel(Error::NoMemory) => NO_MEMORY,
        Fault::Channel(_) => NO_STORAGE,
    }
}

/// `result` with a failure for being `done` already taken as success.
fn unless(done: Failure, result: Result<(), Fault>) -> Result<(), Failure> {
    match result.map_err(reason) {
        Err(failure) if failure != done => Err(failure),
        _ => Ok(()),
    }
}

impl<F: Service> Store for Storage<F> {
    fn read(&self, path: &str) -> Result<Vec<u8>, Failure> {
        let read = self.0.read(path, LARGEST).map_err(reason)?;
        read.ok_or("too large")
    }

    /// A full volume has no room for new bytes beside the old ones, but still
    /// counts wrong passwords and takes a new one.
    fn write(&self, path: &str, data: &[u8]) -> Result<(), Failure> {
        match self.0.put(path, data).map_err(reason) {
            Err(FULL) => match self.0.write_over(path, data).map_err(reason) {
                Err(NOT_FOUND) => Err(FULL),
                written => written,
            },
            put => put,
        }
    }
}

impl<F: Service> Homes for Storage<F> {
    fn directory(&self, path: &str) -> Result<(), Failure> {
        unless(EXISTS, self.0.new_directory(path))
    }

    fn remove(&self, path: &str) -> Result<(), Failure> {
        unless(NOT_FOUND, self.0.remove(path))
    }

    fn empty(&self, path: &str) -> Result<(), Failure> {
        self.empty_sealed(path)
    }
}

impl<F: Service> account_desk::Files for Storage<F> {
    type Items = Self;

    fn items(&self) -> &Self {
        self
    }

    /// None on a volume that never had an account.
    fn homes(&self) -> Result<Vec<String>, Failure> {
        match self.0.directories(ROOT, MAX_HOMES).map_err(reason) {
            Err(NOT_FOUND) => Ok(Vec::new()),
            found => found,
        }
    }
}

impl<F: Service> Client for Storage<F> {
    fn answer(&self, message: &[u8], handle: Option<u64>) -> Result<(), Error> {
        self.0.answer(message, handle)
    }

    fn release(&self, handle: u64) {
        self.0.release(handle);
    }
}

impl<F: Service> volume_desk::Storage for Storage<F> {
    fn wait<'b>(&self, buffer: &'b mut [u8; MAX_MESSAGE]) -> Result<Message<'b>, Failure> {
        self.0.wait(buffer).map_err(|_| NO_STORAGE)
    }

    /// The service ends, closing its channel, when the volume does not mount
    /// or is out of step with the boot counter.
    fn serving(&self) -> Result<(), Failure> {
        match self.0.answers() {
            Err(Fault::Channel(_)) => Err(NO_STORAGE),
            _ => Ok(()),
        }
    }

    fn is_written(&self) -> Result<bool, Failure> {
        self.written()
    }

    fn record_epoch(&self, epoch: u64) -> Result<(), Failure> {
        self.anchor(epoch)
    }

    fn headers(&self) -> Result<([Vec<u8>; 2], u64), Failure> {
        self.held_headers()
    }

    fn replace_header(&self, place: u8, header: &[u8]) -> Result<(), Failure> {
        self.store_header(place, header)
    }

    fn lend(&self, headers: [&[u8]; 2]) -> Option<u64> {
        self.0.lend(headers)
    }

    fn take(&self, memory: u64, lens: [u32; 2]) -> Option<[Vec<u8>; 2]> {
        self.0.take(memory, lens)
    }
}

mod sealed_files;
#[cfg(test)]
mod tests;
