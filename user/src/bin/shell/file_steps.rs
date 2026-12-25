//! The files service and the person at the console, as the steps of
//! [`adkos_shell::steps`] use them.
//!
//! Attack: pending COB-3, logic moved to libraries with host tests, fuzz and
//! mutants

#![forbid(unsafe_code)]

use alloc::vec::Vec;
use core::fmt::{self, Write};

use adkos_shell::files;
use adkos_shell::steps::{Entry, Files, Kind, LARGEST, Person};
use adkos_user::{Error, file};

use super::{Console, FILES, confirmed, log};

const _: () = assert!(files::MAX_PATH == file::MAX_PATH);

/// The files service, on the shell's channel to it.
pub struct Service;

impl Files for Service {
    type Fault = file::Fault;

    fn each(
        &self,
        most: u32,
        path: &str,
        each: &mut dyn FnMut(Entry<'_>),
    ) -> Result<(), file::Fault> {
        file::each(FILES, most, path, |entry| {
            each(Entry {
                name: entry.name.0,
                kind: if entry.kind == file::Kind::Directory {
                    Kind::Directory
                } else {
                    Kind::File
                },
                size: entry.size,
            });
        })
    }

    fn read(&self, path: &str) -> Result<Vec<u8>, file::Fault> {
        read(path, b"")
    }

    fn make(&self, path: &str, directory: bool) -> Result<(), file::Fault> {
        file::new(FILES, path, directory)
    }

    fn set(&self, path: &str, data: &[u8]) -> Result<(), file::Fault> {
        file::set(FILES, path, data)
    }

    fn write(&self, path: &str, offset: u64, data: &[u8]) -> Result<(), file::Fault> {
        file::write_all(FILES, path, offset, data)
    }

    fn create(&self, path: &str, data: &[u8]) -> Result<(), file::Fault> {
        file::create(FILES, path, data)
    }

    fn replace(&self, path: &str, beside: &str, data: &[u8]) -> Result<(), file::Fault> {
        file::replace(FILES, path, beside, data)
    }

    fn remove(&self, path: &str) -> Result<(), file::Fault> {
        file::remove(FILES, path)
    }

    fn rename(&self, path: &str, to: &str) -> Result<(), file::Fault> {
        file::rename(FILES, path, to)
    }
}

impl Person<file::Fault> for Console {
    fn confirmed(&mut self, question: &str) -> Result<bool, fmt::Error> {
        confirmed(question, self)
    }

    fn log(&mut self, line: fmt::Arguments<'_>) -> fmt::Result {
        log(line)
    }

    fn fault(&mut self, fault: file::Fault) -> fmt::Result {
        file_fault(fault, self)
    }
}

pub fn file_fault(fault: file::Fault, console: &mut Console) -> fmt::Result {
    match fault {
        file::Fault::Failed(failure) => writeln!(console, "error: {}", file::explain(failure)),
        file::Fault::Status(code) => {
            writeln!(
                console,
                "error: the files service answered status {code:#x}"
            )
        }
        file::Fault::Channel(Error::PeerClosed) => writeln!(
            console,
            "error: no storage: the files service has ended; its last line says why"
        ),
        file::Fault::Channel(error) => {
            writeln!(
                console,
                "error: the files service did not answer: {error:?}"
            )
        }
    }
}

/// The whole of a file, `suffix` added to its path, up to [`LARGEST`] bytes.
pub fn read(path: &str, suffix: &[u8]) -> Result<Vec<u8>, file::Fault> {
    let mut name = Vec::from(path.as_bytes());
    name.extend_from_slice(suffix);
    let name = core::str::from_utf8(&name).map_err(|_| file::Fault::Channel(Error::BadAddress))?;
    let mut bytes = Vec::new();
    while file::get(FILES, name, bytes.len() as u64, &mut bytes)? > 0 {
        if bytes.len() > LARGEST {
            return Err(file::Fault::Channel(Error::NoMemory));
        }
    }
    Ok(bytes)
}
