//! The channels that `files` has open to directories and files, each with its
//! level and the memory lent on it.
//!
//! Attack: `fuzz serve_directory`

use alloc::collections::BTreeMap;

use adkos_fs::v7::files::Files;
use adkos_fs::v7::volume::Device;
use adkos_protocols::{directory, open_file};
use adkos_serve::channels::Channels;
use adkos_serve::directory::{Pairs, Service};
use adkos_serve::open_file::Memories;
use adkos_wire::{self as wire, Header, status};

use crate::protocol::{self, Session};
use crate::{Error, MAX_MESSAGE, Shared, release, send};

/// A message from a client: its header, its body and its handle.
type Message<'m> = (&'m Header, &'m [u8], Option<u64>);

/// Where an answer and its handles go.
type Answer<'a> = (u32, &'a mut [u8], &'a mut [u64]);

/// Every channel that comes from the two that `files` starts with, which are
/// for the whole volume: that of the shell and that of `users`.
#[derive(Debug)]
pub struct LentFiles {
    first: [u64; 2],
    channels: Channels,
    sessions: BTreeMap<u64, Session>,
    kernel: Kernel,
}

/// The memory that was used last, which is all that is mapped, since a process
/// may map little at once.
#[derive(Debug, Default)]
struct Kernel {
    mapped: Option<(u64, Shared)>,
}

impl Kernel {
    fn map(&mut self, memory: u64) -> Option<&Shared> {
        let last = self.mapped.take().filter(|(known, _)| *known == memory);
        let lent = match last {
            Some((_, lent)) => lent,
            None => Shared::map_lent(memory).ok()?,
        };
        Some(&self.mapped.insert((memory, lent)).1)
    }
}

/// The most handles a message brings on a channel to a directory or a file.
pub const MESSAGE_HANDLES: usize = if directory::MESSAGE_HANDLES > open_file::MESSAGE_HANDLES {
    directory::MESSAGE_HANDLES
} else {
    open_file::MESSAGE_HANDLES
};

impl LentFiles {
    /// Serves the whole volume on the channel of `shell`, but for the tree of
    /// the users service, and that tree on the channel of `users`.
    #[must_use]
    pub fn new(shell: u64, users: u64) -> Self {
        Self {
            first: [shell, users],
            channels: Channels::of_volume(shell, users),
            sessions: BTreeMap::new(),
            kernel: Kernel::default(),
        }
    }

    /// The channels that come from the first two.
    pub fn others(&self) -> impl Iterator<Item = u64> {
        self.channels.ids().filter(|id| !self.first.contains(id))
    }

    /// Answers a message that came from `channel` at the date `now`, whose handle
    /// is closed or kept here.
    ///
    /// # Errors
    ///
    /// When the answer did not reach the client.
    pub fn answer<D: Device>(
        &mut self,
        files: &mut Files<D>,
        (channel, now): (u64, u64),
        (header, body, moved): Message<'_>,
    ) -> Result<(), Error> {
        let is_file = self.channels.file(channel).is_some();
        let speaks = if is_file {
            open_file::speaks::<{ open_file::SINCE }>()
        } else {
            directory::speaks::<{ directory::SINCE }>()
        };
        let session = self.sessions.entry(channel).or_default();
        let accepted = if header.kind == wire::Kind::Request {
            protocol::accept(channel, session, header, body, speaks)
        } else {
            Ok(None)
        };
        let Ok(Some(level)) = accepted else {
            moved.into_iter().for_each(release);
            return accepted.map(drop);
        };
        let mut service = self.service(files, now);
        let mut bytes = [0; MAX_MESSAGE];
        let mut handles = [0; 1];
        let answer = (level, &mut bytes[..], &mut handles[..]);
        let (len, count) = if is_file {
            answer_file(&mut service, channel, (header, body, moved), answer)
        } else {
            answer_directory(&mut service, channel, (header, body, moved), answer)
        }
        .map_err(|_| Error::BadCall)?;
        let given = (count == 1).then_some(handles[0]);
        if header.transaction == 0 {
            given.into_iter().for_each(release);
            return Ok(());
        }
        let sent = send(channel, bytes.get(..len).unwrap_or_default(), given);
        sent.map(drop)
            .inspect_err(|_| given.into_iter().for_each(release))
    }

    /// Forgets a channel whose client closed it at the date `now`.
    pub fn close<D: Device>(&mut self, files: &mut Files<D>, (channel, now): (u64, u64)) {
        self.sessions.remove(&channel);
        self.service(files, now).close(channel);
    }

    fn service<'s, D: Device>(
        &'s mut self,
        files: &'s mut Files<D>,
        now: u64,
    ) -> Service<'s, D, Kernel> {
        Service {
            files,
            channels: &mut self.channels,
            pairs: &mut self.kernel,
            now,
        }
    }

    /// Tells the clients that watch what changed, and whether all could be told:
    /// one that does not take its messages is told later.
    pub fn tell(&mut self) -> bool {
        let sessions = &self.sessions;
        self.channels.tell(|channel| {
            let level = sessions.get(&channel).and_then(Session::level);
            let event = directory::Event::Changed(directory::ChangedEvent::default());
            let sent = protocol::send_with(channel, |bytes, handles| {
                event.encode(level.unwrap_or(directory::SINCE), bytes, handles)
            });
            sent != Err(Error::WouldBlock)
        })
    }
}

fn answer_directory<D: Device>(
    service: &mut Service<'_, D, Kernel>,
    channel: u64,
    (header, body, moved): Message<'_>,
    answer: Answer<'_>,
) -> Result<(usize, usize), wire::Error> {
    let request = directory::Request::decode(header, body, moved.as_slice(), answer.0);
    moved.into_iter().for_each(release);
    match request {
        Ok(request) => service.answer((channel, header), &request, answer),
        Err(error) => refuse(header, error, answer),
    }
}

/// Answers for a file, which keeps the handle of the memory that is lent.
fn answer_file<D: Device>(
    service: &mut Service<'_, D, Kernel>,
    channel: u64,
    (header, body, moved): Message<'_>,
    answer: Answer<'_>,
) -> Result<(usize, usize), wire::Error> {
    match open_file::Request::decode(header, body, moved.as_slice(), answer.0) {
        Ok(request) => service.answer_file((channel, header), &request, answer),
        Err(error) => {
            moved.into_iter().for_each(release);
            refuse(header, error, answer)
        }
    }
}

/// Answers a request that does not decode.
fn refuse(
    header: &Header,
    error: wire::Error,
    (level, bytes, handles): Answer<'_>,
) -> Result<(usize, usize), wire::Error> {
    let status = match error {
        wire::Error::Method => status::UNKNOWN_METHOD,
        _ => status::BAD_MESSAGE,
    };
    wire::answer(header, Err::<&u32, _>(status), level, bytes, handles)
}

impl Pairs for Kernel {
    fn pair(&mut self) -> Option<[u64; 2]> {
        let (end, given) = crate::channel().ok()?;
        protocol::limit(end, MESSAGE_HANDLES);
        Some([end, given])
    }

    fn close(&mut self, end: u64) {
        release(end);
    }
}

impl Memories for Kernel {
    fn size(&mut self, memory: u64) -> Option<u64> {
        let lent = self.map(memory)?;
        Some(size_of_val(lent.words()) as u64)
    }

    fn read(&mut self, memory: u64, at: u64, bytes: &mut [u8]) -> bool {
        let at = usize::try_from(at).unwrap_or(usize::MAX);
        let lent = self.map(memory);
        lent.is_some_and(|lent| lent.read_bytes(at, bytes) == bytes.len())
    }

    fn write(&mut self, memory: u64, at: u64, bytes: &[u8]) -> bool {
        let at = usize::try_from(at).unwrap_or(usize::MAX);
        let lent = self.map(memory);
        lent.is_some_and(|lent| lent.write_bytes(at, bytes) == bytes.len())
    }

    fn end(&mut self, memory: u64) {
        self.mapped.take_if(|(known, _)| *known == memory);
        release(memory);
    }
}
