//! The files service, on its channel.
//!
//! Attack: none, calls the service, with no logic

#![forbid(unsafe_code)]

use alloc::vec::Vec;

use adkos_user::client::Client;
use adkos_user::file::{Entry, Fault};
use adkos_user::{Error, MAX_MESSAGE, file, headers, protocol, release, send, storage};
use adkos_wire::Header;

pub(super) struct Files(pub(super) u64);

impl storage::Files for Files {
    fn get(&self, path: &str, offset: u64, into: &mut Vec<u8>) -> Result<usize, Fault> {
        file::get(self.0, path, offset, into)
    }

    fn set(&self, path: &str, data: &[u8]) -> Result<(), Fault> {
        file::set(self.0, path, data)
    }

    fn new_directory(&self, path: &str) -> Result<(), Fault> {
        file::new(self.0, path, true)
    }

    fn remove(&self, path: &str) -> Result<(), Fault> {
        file::remove(self.0, path)
    }

    fn list(&self, path: &str, each: &mut dyn FnMut(&Entry<'_>)) -> Result<bool, Fault> {
        file::list(self.0, path, 0, each)
    }

    fn wait<'b>(
        &self,
        buffer: &'b mut [u8; MAX_MESSAGE],
    ) -> Result<(Header, &'b [u8], Option<u64>), Error> {
        protocol::wait_message(self.0, buffer)
    }

    fn lend(&self, headers: [&[u8]; 2]) -> Option<u64> {
        headers::lend(headers)
    }

    fn take(&self, memory: u64, lens: [u32; 2]) -> Option<[Vec<u8>; 2]> {
        headers::take(memory, lens)
    }
}

impl Client for Files {
    fn answer(&self, message: &[u8], handle: Option<u64>) -> Result<(), Error> {
        send(self.0, message, handle).map(drop)
    }

    fn release(&self, handle: u64) {
        release(handle);
    }
}
