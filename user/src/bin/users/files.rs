//! The accounts' files, through the files service.
//!
//! Attack: pending AUD-2, account logic moved to a library with host tests

#![forbid(unsafe_code)]

use alloc::string::String;
use alloc::vec::Vec;

use adkos_user::{account, file};
use adkos_vault::account::Store;
use adkos_vault::account::manage::Homes;

use super::Failure;

const LARGEST: usize = 1 << 16;

/// The files service, on its channel.
pub(super) struct Files(pub(super) u64);

impl Files {
    pub(super) fn check<T>(result: Result<T, file::Fault>) -> Result<T, Failure> {
        result.map_err(|fault| match fault {
            file::Fault::Failed(file::Failure::NotFound) => "not found",
            file::Fault::Failed(file::Failure::Exists) => "exists",
            file::Fault::Failed(file::Failure::Device) => "storage device",
            file::Fault::Failed(file::Failure::Corrupt) => "storage corrupt",
            file::Fault::Failed(file::Failure::Full | file::Failure::TooLarge) => "storage full",
            file::Fault::Failed(_) | file::Fault::Status(_) => "storage",
            file::Fault::Channel(_) => "no storage",
        })
    }

    pub(super) fn read(&self, path: &str) -> Result<Vec<u8>, Failure> {
        let mut bytes = Vec::new();
        loop {
            let offset = bytes.len() as u64;
            if Self::check(file::get(self.0, path, offset, &mut bytes))? == 0 {
                return Ok(bytes);
            }
            if bytes.len() > LARGEST {
                return Err("too large");
            }
        }
    }

    pub(super) fn write(&self, path: &str, data: &[u8]) -> Result<(), Failure> {
        Self::check(file::set(self.0, path, data))
    }

    /// Whether `files` serves the volume it was answered: it ends, closing
    /// its channel, when the volume does not mount or is out of step with
    /// the boot counter.
    pub(super) fn serving(&self) -> Result<(), Failure> {
        match Self::check(file::list(self.0, "/", 0, |_| {})) {
            Err(failure @ "no storage") => Err(failure),
            _ => Ok(()),
        }
    }
}

impl Store for Files {
    fn read(&self, path: &str) -> Result<Vec<u8>, Failure> {
        Self::read(self, path)
    }

    fn write(&self, path: &str, data: &[u8]) -> Result<(), Failure> {
        Self::write(self, path, data)
    }
}

impl Homes for Files {
    fn directory(&self, path: &str) -> Result<(), Failure> {
        match Self::check(file::new(self.0, path, true)) {
            Ok(()) | Err("exists") => Ok(()),
            Err(failure) => Err(failure),
        }
    }

    fn remove(&self, path: &str) -> Result<(), Failure> {
        match Self::check(file::remove(self.0, path)) {
            Ok(()) | Err("not found") => Ok(()),
            Err(failure) => Err(failure),
        }
    }

    /// Removes everything in the directory `path`, which holds only files and
    /// may be gone already, after a removal cut short.
    fn empty(&self, path: &str) -> Result<(), Failure> {
        let first = || {
            let mut names = Vec::new();
            let more = Self::check(file::list(self.0, path, 0, |entry| {
                names.push(String::from(entry.name.0));
            }))?;
            Ok((names, more))
        };
        let remove = |name: &str| self.remove(&alloc::format!("{path}/{name}"));
        match account::remove_all(first, remove) {
            Ok(true) | Err("not found") => Ok(()),
            Ok(false) => Err("storage"),
            Err(failure) => Err(failure),
        }
    }
}

impl adkos_user::account_desk::Files for Files {
    fn erase(&self, path: &str) -> Result<(), Failure> {
        Self::check(file::remove(self.0, path))
    }
}
