//! Calls to a file service over the `file` protocol, at its first level.
//!
//! Attack: pending PRE-2, the IDL generates a fuzz target and a proof per
//! protocol

pub use adkos_protocols::file::*;
use adkos_wire::{Bytes, Handle, MAX_MESSAGE, Text, Wire};

use super::Error;
use super::protocol::{self, patience};

/// Why a call did not succeed.
pub type Fault = protocol::Fault<Failure>;

fn call<'b, T: Wire<'b>>(
    channel: u64,
    request: &Request<'_>,
    buffer: &'b mut [u8; MAX_MESSAGE],
    slot: &'b mut u64,
) -> Result<T, Fault> {
    protocol::ask(
        channel,
        patience::FILES,
        |call, bytes, handles| request.encode(call, SINCE, bytes, handles),
        (buffer, slot),
        SINCE,
        Failure::from_value,
    )
}

fn done(channel: u64, request: &Request<'_>) -> Result<(), Fault> {
    let mut buffer = [0; MAX_MESSAGE];
    call::<NewResponse>(channel, request, &mut buffer, &mut 0).map(drop)
}

fn text(path: &str) -> Text<'_, MAX_PATH> {
    Text(path)
}

/// Calls `each` with the entries of `path` from the `start`th on, one
/// page at most, and says whether more follow. A file lists as itself.
pub fn list(
    channel: u64,
    at: &str,
    start: u32,
    mut each: impl FnMut(&Entry<'_>),
) -> Result<bool, Fault> {
    let mut buffer = [0; MAX_MESSAGE];
    let request = Request::List(ListRequest::default().with_path(text(at)).with_start(start));
    let mut slot = 0;
    let page = call::<ListResponse<'_>>(channel, &request, &mut buffer, &mut slot)?;
    page.entries.as_slice().iter().for_each(&mut each);
    Ok(page.more)
}

/// Calls `each` with every entry of `at`, page after page, up to `most` of
/// them, past which it fails with [`Error::NoMemory`]. A page that says more
/// follow but holds no entry is a bad answer, so a listing always ends.
pub fn each(
    channel: u64,
    most: u32,
    at: &str,
    mut each: impl FnMut(&Entry<'_>),
) -> Result<(), Fault> {
    let mut start: u32 = 0;
    loop {
        let before = start;
        let more = list(channel, at, start, |entry| {
            each(entry);
            start = start.saturating_add(1);
        })?;
        if start > most {
            return Err(Fault::Channel(Error::NoMemory));
        }
        if !more {
            return Ok(());
        }
        if start == before {
            return Err(Fault::Channel(Error::BadCall));
        }
    }
}

/// Appends to `out` the bytes of `at` from `offset` on, at most
/// [`MAX_DATA`] of them, and returns how many; 0 means the end.
pub fn get(
    channel: u64,
    at: &str,
    offset: u64,
    out: &mut alloc::vec::Vec<u8>,
) -> Result<usize, Fault> {
    let mut buffer = [0; MAX_MESSAGE];
    let request = Request::Get(
        GetRequest::default()
            .with_path(text(at))
            .with_offset(offset),
    );
    let mut slot = 0;
    let data = call::<GetResponse<'_>>(channel, &request, &mut buffer, &mut slot)?
        .data
        .0;
    out.extend_from_slice(data);
    Ok(data.len())
}

/// Creates an empty file, or a directory.
pub fn new(channel: u64, at: &str, directory: bool) -> Result<(), Fault> {
    let request = if directory {
        Request::NewDirectory(NewDirectoryRequest::default().with_path(text(at)))
    } else {
        Request::New(NewRequest::default().with_path(text(at)))
    };
    done(channel, &request)
}

/// Replaces the contents of a file, creating it if needed.
pub fn set(channel: u64, at: &str, data: &[u8]) -> Result<(), Fault> {
    let data = Bytes(data);
    done(
        channel,
        &Request::Set(SetRequest::default().with_path(text(at)).with_data(data)),
    )
}

/// Writes `data` at `offset`, which may be at most the file's size.
pub fn write(channel: u64, at: &str, offset: u64, data: &[u8]) -> Result<(), Fault> {
    let data = Bytes(data);
    done(
        channel,
        &Request::Write(
            WriteRequest::default()
                .with_path(text(at))
                .with_offset(offset)
                .with_data(data),
        ),
    )
}

/// Writes `data`, of any length, from `offset` on, [`MAX_DATA`] bytes a
/// message. One that fails leaves the messages before it written.
pub fn write_all(channel: u64, at: &str, mut offset: u64, data: &[u8]) -> Result<(), Fault> {
    for chunk in data.chunks(MAX_DATA) {
        write(channel, at, offset, chunk)?;
        offset = offset.saturating_add(chunk.len() as u64);
    }
    Ok(())
}

/// Creates the file `at` with `data`, of any length, and removes it again
/// when a write fails. A part of it is left when that fails too, or when
/// the power is lost meanwhile.
pub fn create(channel: u64, at: &str, data: &[u8]) -> Result<(), Fault> {
    new(channel, at, false)?;
    write_all(channel, at, 0, data).inspect_err(|_| discard(channel, at))
}

/// Puts `data`, of any length, in place of the file `at` in one step: it is
/// written to `beside`, a free path in the same volume, and then renamed
/// over `at`. When it fails, or the power is lost, `at` holds its old bytes
/// or the new ones, whole.
pub fn replace(channel: u64, at: &str, beside: &str, data: &[u8]) -> Result<(), Fault> {
    create(channel, beside, data)?;
    rename(channel, beside, at).inspect_err(|_| discard(channel, beside))
}

/// Removes the file `at`, which a failed write leaves of no use.
fn discard(channel: u64, at: &str) {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "the caller is told of the failure before this one; a file that stays is documented"
    )]
    let _ = remove(channel, at);
}

/// Removes a file or an empty directory.
pub fn remove(channel: u64, at: &str) -> Result<(), Fault> {
    done(
        channel,
        &Request::Remove(RemoveRequest::default().with_path(text(at))),
    )
}

/// Moves `at` to `to`.
pub fn rename(channel: u64, at: &str, to: &str) -> Result<(), Fault> {
    let request = Request::Rename(
        RenameRequest::default()
            .with_path(text(at))
            .with_to(text(to)),
    );
    done(channel, &request)
}

/// Copies the file into the shared memory `into` lends with the write
/// right, as far as it fits, and returns the file's size.
pub fn map(channel: u64, at: &str, into: u64) -> Result<u64, Fault> {
    let mut buffer = [0; MAX_MESSAGE];
    let request = Request::Map(
        MapRequest::default()
            .with_path(text(at))
            .with_into(Handle::new(into)),
    );
    call::<MapResponse>(channel, &request, &mut buffer, &mut 0).map(|mapped| mapped.size)
}

/// What `failure` means to the person who typed the line, and what to type
/// instead.
#[must_use]
pub const fn explain(failure: Failure) -> &'static str {
    match failure {
        Failure::Device => "the disk could not read or write it; try again",
        Failure::Corrupt => "the volume is damaged where it lies; copy out what you still need",
        Failure::NotFound => "no such file or directory; ls shows what is there",
        Failure::Exists => "a file or directory of that name exists; pick another name",
        Failure::NotEmpty => "the directory is not empty; rm what it holds first",
        Failure::Full => {
            "no room is left on the volume or in that directory; rm what you no longer need"
        }
        Failure::BadName => {
            "a name has 1 to 255 bytes, without white space at its ends, / or control characters, with each accented letter as one character (Unicode NFC), and is not . or ..; a directory cannot move into itself"
        }
        Failure::NotDirectory => "a part of the path is a file; ls its parent to see which",
        Failure::IsDirectory => "it is a directory; ls it, or rm it once it is empty",
        Failure::TooLarge => {
            "it is larger than one step of the files service takes; write less at a time"
        }
        Failure::OnlyRead => "it can only be read",
        Failure::Denied => "that place is kept by the users service; the shell cannot reach it",
        _ => "the files service refused it for a reason newer than this shell",
    }
}
