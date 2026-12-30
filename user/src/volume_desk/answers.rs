//! What the disk answers `files`: volume keys, headers to store and the boot
//! counter.
//!
//! Attack: `mutants user/src/volume_desk/answers.rs`

use alloc::vec::Vec;

use adkos_vault::account::NO_MEMORY;
use adkos_wire::{Handle, Header, Wire};

use super::{Failure, NO_STORAGE, Storage};
use crate::{client, volume};

/// Answers the `request` of `files` for a new volume with `response` and its
/// `headers`, the first and the finished one; refuses it when there is no
/// memory for them, so that `files` does not wait on.
///
/// # Errors
///
/// Why `files` got no volume.
pub(super) fn answer_new(
    files: &impl Storage,
    request: &Header,
    response: volume::NewResponse<'_>,
    headers: [&[u8]; 2],
) -> Result<(), Failure> {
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
pub(super) fn answer_open(
    files: &impl Storage,
    request: &Header,
    response: volume::OpenResponse<'_>,
    stored: Option<&(usize, Vec<u8>)>,
) -> Result<(), Failure> {
    let Some((place, header)) = stored else {
        return answer(files, request, &response);
    };
    let (lent, length) = lend_or_refuse(files, request, header)?;
    let response = response
        .with_header(Some(Handle::new(lent)))
        .with_length(length)
        .with_place(u8::from(*place != 0));
    answer(files, request, &response).inspect_err(|_| files.release(lent))
}

/// Answers the `request` of `files` to seal the disk again with `response` and
/// the header to store, with the copy it goes in first, as [`answer_open`]
/// does.
///
/// # Errors
///
/// Why `files` got no header.
pub(super) fn answer_reseal(
    files: &impl Storage,
    request: &Header,
    response: volume::ResealResponse,
    (place, header): &(usize, Vec<u8>),
) -> Result<(), Failure> {
    let (lent, length) = lend_or_refuse(files, request, header)?;
    let response = response
        .with_header(Handle::new(lent))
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
pub(super) fn answer_advance(
    files: &impl Storage,
    request: &Header,
    epoch: Result<u64, Failure>,
) -> Result<(), Failure> {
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

/// Answers the `request` of `files` that the volume may adopt the boot
/// counter's value.
///
/// # Errors
///
/// That `files` got no answer.
pub(super) fn answer_adopt(files: &impl Storage, request: &Header) -> Result<(), Failure> {
    answer(files, request, &volume::AdoptResponse::default())
}

/// Answers the `request` of `files` that the volume may be read only.
///
/// # Errors
///
/// That `files` got no answer.
pub(super) fn answer_only_read(files: &impl Storage, request: &Header) -> Result<(), Failure> {
    answer(files, request, &volume::OnlyReadResponse::default())
}

/// Refuses the `request` of `files`.
pub(super) fn refuse(files: &impl Storage, request: &Header) {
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
) -> Result<(), Failure> {
    client::answer(files, request, Ok(response), volume::SINCE).map_err(|_| NO_STORAGE)
}

/// The memory that lends `header` for the answer to `request`, which is
/// refused when there is none, and the header's length.
fn lend_or_refuse(
    files: &impl Storage,
    request: &Header,
    header: &[u8],
) -> Result<(u64, u32), Failure> {
    let Some((lent, [length, _])) = lend_measured(files, [header, &[]]) else {
        refuse(files, request);
        return Err(NO_MEMORY);
    };
    Ok((lent, length))
}

/// [`Storage::lend`], with the length of each header.
fn lend_measured(files: &impl Storage, headers: [&[u8]; 2]) -> Option<(u64, [u32; 2])> {
    let [first, second] = headers.map(|header| u32::try_from(header.len()).ok());
    let lens = [first?, second?];
    Some((files.lend(headers)?, lens))
}
