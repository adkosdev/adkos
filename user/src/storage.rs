//! The accounts' files and the volume headers, as the files service answers
//! `users`.
//!
//! Attack: `mutants user/src/storage.rs`

use alloc::string::String;
use alloc::vec::Vec;

use adkos_vault::account::Store;
use adkos_vault::account::manage::Homes;

use crate::client::{Client, Message};
use crate::file::{Entry, Failure as Refusal, Fault};
use crate::{Error, MAX_MESSAGE, account, account_desk, volume_desk};

type Failure = &'static str;

/// The most bytes of a file that are read, give or take an answer.
const LARGEST: usize = 1 << 16;
const NOT_FOUND: Failure = "not found";
const EXISTS: Failure = "exists";
/// The files service is gone.
const NO_STORAGE: Failure = "no storage";

/// The files service: the calls to it, and the memory lent to it.
pub trait Service: Client {
    /// Appends to `into` what the file at `path` holds from `offset` on, as
    /// far as an answer takes, and returns how much; 0 means the end.
    fn get(&self, path: &str, offset: u64, into: &mut Vec<u8>) -> Result<usize, Fault>;
    /// Replaces the file at `path`, creating it if needed.
    fn set(&self, path: &str, data: &[u8]) -> Result<(), Fault>;
    fn new_directory(&self, path: &str) -> Result<(), Fault>;
    /// Removes a file or an empty directory.
    fn remove(&self, path: &str) -> Result<(), Fault>;
    /// Calls `each` with the entries on the first page of the directory
    /// `path`, and says whether more follow.
    fn list(&self, path: &str, each: &mut dyn FnMut(&Entry<'_>)) -> Result<bool, Fault>;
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

/// Why a call failed, as `users` says it.
fn reason(fault: Fault) -> Failure {
    match fault {
        Fault::Failed(Refusal::NotFound) => NOT_FOUND,
        Fault::Failed(Refusal::Exists) => EXISTS,
        Fault::Failed(Refusal::Device) => "storage device",
        Fault::Failed(Refusal::Corrupt) => "storage corrupt",
        Fault::Failed(Refusal::Full | Refusal::TooLarge) => "storage full",
        Fault::Failed(_) | Fault::Status(_) => "storage",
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

/// All that `get` appends from each offset on until it appends nothing;
/// `None` once that is more than `most` bytes.
pub fn whole(
    most: usize,
    mut get: impl FnMut(u64, &mut Vec<u8>) -> Result<usize, Fault>,
) -> Result<Option<Vec<u8>>, Fault> {
    let mut bytes = Vec::new();
    while get(bytes.len() as u64, &mut bytes)? > 0 {
        if bytes.len() > most {
            return Ok(None);
        }
    }
    Ok(Some(bytes))
}

impl<F: Service> Store for Storage<F> {
    fn read(&self, path: &str) -> Result<Vec<u8>, Failure> {
        whole(LARGEST, |offset, into| self.0.get(path, offset, into))
            .map_err(reason)?
            .ok_or("too large")
    }

    fn write(&self, path: &str, data: &[u8]) -> Result<(), Failure> {
        self.0.set(path, data).map_err(reason)
    }
}

impl<F: Service> Homes for Storage<F> {
    fn directory(&self, path: &str) -> Result<(), Failure> {
        unless(EXISTS, self.0.new_directory(path))
    }

    fn remove(&self, path: &str) -> Result<(), Failure> {
        unless(NOT_FOUND, self.0.remove(path))
    }

    /// Removes everything in the directory `path`, which holds only files and
    /// may be gone already, after a removal cut short.
    fn empty(&self, path: &str) -> Result<(), Failure> {
        let first = || {
            let mut names = Vec::new();
            let mut keep = |entry: &Entry<'_>| names.push(String::from(entry.name.0));
            let more = self.0.list(path, &mut keep).map_err(reason)?;
            Ok((names, more))
        };
        let remove = |name: &str| self.remove(&alloc::format!("{path}/{name}"));
        match account::remove_all(first, remove) {
            Ok(true) | Err(NOT_FOUND) => Ok(()),
            Ok(false) => Err("storage"),
            Err(failure) => Err(failure),
        }
    }
}

impl<F: Service> account_desk::Files for Storage<F> {
    fn erase(&self, path: &str) -> Result<(), Failure> {
        self.0.remove(path).map_err(reason)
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
        match self.0.list("/", &mut |_| {}) {
            Err(Fault::Channel(_)) => Err(NO_STORAGE),
            _ => Ok(()),
        }
    }

    fn lend(&self, headers: [&[u8]; 2]) -> Option<u64> {
        self.0.lend(headers)
    }

    fn take(&self, memory: u64, lens: [u32; 2]) -> Option<[Vec<u8>; 2]> {
        self.0.take(memory, lens)
    }
}

#[cfg(test)]
mod tests;
