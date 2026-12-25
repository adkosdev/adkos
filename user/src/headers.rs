//! Shared memory that carries volume headers between `files` and `users`,
//! which are larger than a message, and the answers of `users` that hold them.
//!
//! Attack: `fuzz volume_header`

use alloc::vec::Vec;

use adkos_vault::account::NO_MEMORY;
use adkos_vault::header::COPY;
use adkos_wire::{Handle, Header, Wire};

use crate::volume_desk::Storage;
use crate::{MAX_SHARED_PAGES, Shared, client, release, volume};

const PAGE: usize = 4096;

/// New shared memory holding `first` and then `second`, to give away; `None`
/// when there is no memory for it.
#[must_use]
pub fn lend([first, second]: [&[u8]; 2]) -> Option<u64> {
    let len = first.len().checked_add(second.len())?;
    let pages = u64::try_from(len.div_ceil(PAGE).max(1)).ok()?;
    let (handle, memory) = Shared::create(pages).ok()?;
    let written = memory.write_bytes(0, first) == first.len()
        && memory.write_bytes(first.len(), second) == second.len();
    if written {
        return Some(handle);
    }
    release(handle);
    None
}

/// Copies the `lens` bytes that `memory` holds one after another, and closes
/// it; `None` when a length is past a copy of a header or it holds fewer.
#[must_use]
pub fn take(memory: u64, lens: [u32; 2]) -> Option<[Vec<u8>; 2]> {
    let taken = copy(memory, lens);
    release(memory);
    taken
}

fn copy(memory: u64, [first, second]: [u32; 2]) -> Option<[Vec<u8>; 2]> {
    let shared = Shared::map_lent(memory).ok()?;
    let part = |offset, len: u32| {
        let len = usize::try_from(len).ok().filter(|len| *len <= COPY)?;
        let mut bytes = alloc::vec![0; len];
        (shared.read_bytes(offset, &mut bytes) == len).then_some(bytes)
    };
    let first = part(0, first)?;
    let second = part(first.len(), second)?;
    Some([first, second])
}

/// Both copies fit one shared memory, each at the longest a header may be.
const _: () = assert!(2 * adkos_vault::header::MAX_HEADER as u64 <= MAX_SHARED_PAGES * PAGE as u64);

/// Answers the `request` of `files` for a new volume with `response` and its
/// `headers`, the first and the finished one; refuses it when there is no
/// memory for them, so that `files` does not wait on.
///
/// # Errors
///
/// Why `files` got no volume.
pub fn answer_new(
    files: &impl Storage,
    request: &Header,
    response: volume::NewResponse<'_>,
    headers: [&[u8]; 2],
) -> Result<(), &'static str> {
    let Some((lent, [first, finished])) = lend_measured(files, headers) else {
        refuse(files, request);
        return Err(NO_MEMORY);
    };
    let response = response
        .with_headers(Handle::new(lent))
        .with_first(first)
        .with_finished(finished);
    answer(files, request, &response).inspect_err(|_| files.release(lent))
}

/// Answers the `request` of `files` to open a volume with `response` and,
/// when there is one, the header to store with the copy it goes in first;
/// refuses it when there is no memory for the header.
///
/// # Errors
///
/// Why `files` got no volume.
pub fn answer_open(
    files: &impl Storage,
    request: &Header,
    response: volume::OpenResponse<'_>,
    stored: Option<&(usize, Vec<u8>)>,
) -> Result<(), &'static str> {
    let Some((place, header)) = stored else {
        return answer(files, request, &response);
    };
    let Some((lent, [length, _])) = lend_measured(files, [header, &[]]) else {
        refuse(files, request);
        return Err(NO_MEMORY);
    };
    let response = response
        .with_header(Some(Handle::new(lent)))
        .with_length(length)
        .with_place(u8::from(*place != 0));
    answer(files, request, &response).inspect_err(|_| files.release(lent))
}

/// Answers the `request` of `files` to move the boot counter on with its new
/// value, or refuses it and passes on why the counter did not move.
///
/// # Errors
///
/// That failure, or that `files` got no answer.
pub fn answer_advance(
    files: &impl Storage,
    request: &Header,
    epoch: Result<u64, &'static str>,
) -> Result<(), &'static str> {
    match epoch {
        Ok(epoch) => {
            let response = volume::AdvanceResponse::default().with_epoch(epoch);
            answer(files, request, &response)
        }
        Err(failure) => {
            refuse(files, request);
            Err(failure)
        }
    }
}

/// Refuses the `request` of `files`.
pub fn refuse(files: &impl Storage, request: &Header) {
    let refused = volume::Failure::Refused.value();
    #[expect(
        clippy::let_underscore_must_use,
        reason = "`files` misses a refusal only once it stopped, or stopped draining its channel"
    )]
    let _ = client::answer::<u32>(files, request, Err(refused), volume::SINCE);
}

fn answer<'a, T: Wire<'a>>(
    files: &impl Storage,
    request: &Header,
    response: &T,
) -> Result<(), &'static str> {
    client::answer(files, request, Ok(response), volume::SINCE).map_err(|_| "no storage")
}

/// [`Storage::lend`], with the length of each header.
fn lend_measured(files: &impl Storage, headers: [&[u8]; 2]) -> Option<(u64, [u32; 2])> {
    let [first, second] = headers.map(|header| u32::try_from(header.len()).ok());
    let lens = [first?, second?];
    Some((files.lend(headers)?, lens))
}
