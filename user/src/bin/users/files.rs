//! The files service, on its channel.
//!
//! Attack: `fuzz protocols`

#![forbid(unsafe_code)]

use alloc::string::String;
use alloc::vec::Vec;

use adkos_fs::v7::Block;
use adkos_protocols::open_file::{Failure, MAX_DATA};
use adkos_protocols::sealed;
use adkos_user::client::{Client, Message};
use adkos_user::files::{self, Fault, How, Refusal, Rights};
use adkos_user::protocol::{self, patience};
use adkos_user::storage::{SealedFault, Service};
use adkos_user::{Error, MAX_MESSAGE, headers, release, send};
use adkos_wire::Wire;

const READ_AND_WRITE: Rights = Rights::READ.union(Rights::WRITE);

pub(super) struct Files(pub(super) u64);

/// `path` from the root, as the files service takes it.
fn below(path: &str) -> &str {
    path.trim_start_matches('/')
}

impl Service for Files {
    fn read(&self, path: &str, most: usize) -> Result<Option<Vec<u8>>, Fault> {
        let file = files::open(self.0, below(path), How::default(), Rights::READ)?;
        if file.about()?.size > most as u64 {
            return Ok(None);
        }
        file.whole(most).map(Some)
    }

    fn put(&self, path: &str, data: &[u8]) -> Result<(), Fault> {
        files::put(self.0, below(path), data, false)
    }

    fn write_over(&self, path: &str, data: &[u8]) -> Result<(), Fault> {
        let file = files::open(self.0, below(path), How::default(), READ_AND_WRITE)?;
        if data.len() > MAX_DATA || file.about()?.size != data.len() as u64 {
            return Err(Fault::Failed(Refusal::File(Failure::NoRoom)));
        }
        file.write_all(Some(0), data)?;
        file.sync()
    }

    fn new_directory(&self, path: &str) -> Result<(), Fault> {
        files::make(self.0, below(path))
    }

    fn directories(&self, path: &str, most: usize) -> Result<Vec<String>, Fault> {
        let mut names = Vec::new();
        files::enter(self.0, below(path), Rights::READ)?.each(most, |entry| {
            if entry.about.kind == files::Kind::Directory {
                names.push(String::from(entry.name.0));
            }
        })?;
        Ok(names)
    }

    fn remove(&self, path: &str) -> Result<(), Fault> {
        files::remove_any(self.0, below(path))
    }

    fn answers(&self) -> Result<(), Fault> {
        files::about(self.0, "").map(drop)
    }

    fn ask<'b, T: Wire<'b>>(
        &self,
        request: &sealed::Request<'_>,
        answer: (&'b mut [u8; MAX_MESSAGE], &'b mut u64),
    ) -> Result<T, SealedFault> {
        let encode = |call, bytes: &mut [u8], handles: &mut [u64]| {
            request.encode(call, sealed::SINCE, bytes, handles)
        };
        let failure = sealed::Failure::from_value;
        protocol::ask(
            self.0,
            patience::FILES,
            encode,
            answer,
            sealed::SINCE,
            failure,
        )
    }

    fn lend_block<T>(
        &self,
        block: &mut Block,
        ask: impl FnOnce(u64) -> Result<T, SealedFault>,
    ) -> Result<T, SealedFault> {
        headers::lend_block(block, ask)
    }

    fn wait<'b>(&self, buffer: &'b mut [u8; MAX_MESSAGE]) -> Result<Message<'b>, Error> {
        protocol::wait_message_within(self.0, patience::VOLUME, buffer)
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
