//! The channels that `files` has open to directories and files, each with its
//! level, the memory lent on it and the events its client was not told yet.
//!
//! Attack: `fuzz serve_directory`

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use adkos_fs::v7::files::{Files, ROOT};
use adkos_fs::v7::volume::Device;
use adkos_protocols::{directory, open_file};
use adkos_serve::channels::{Channels, Directory, MAX_CHANNELS};
use adkos_serve::directory::{Pairs, Service};
use adkos_serve::file::NO_DATE;
use adkos_serve::open_file::Memories;
use adkos_wire::{self as wire, Header, status};

use crate::protocol::{self, Session, Speaks};
use crate::{Error, MAX_MESSAGE, Shared, release, send};

/// A message from a client: its header, its body and its handle.
type Message<'m> = (&'m Header, &'m [u8], Option<u64>);

/// Where an answer and its handles go.
type Answer<'a> = (&'a mut [u8], &'a mut [u64]);

/// Every channel that comes from the first one, which is for the whole volume.
#[derive(Debug)]
pub struct LentFiles {
    first: u64,
    channels: Channels,
    sessions: BTreeMap<u64, Session>,
    kernel: Kernel,
    /// The clients to tell that something changed.
    due: Vec<u64>,
}

/// The memory lent, mapped for as long as it is.
#[derive(Debug, Default)]
struct Kernel {
    lent: BTreeMap<u64, Shared>,
}

impl LentFiles {
    /// Serves the whole volume on `first`.
    #[must_use]
    pub fn new(first: u64) -> Self {
        let mut channels = Channels::default();
        let whole = Directory {
            channel: first,
            owner: ROOT,
            rights: directory::Rights::ALL,
        };
        channels.lend(whole, MAX_CHANNELS);
        Self {
            first,
            channels,
            sessions: BTreeMap::new(),
            kernel: Kernel::default(),
            due: Vec::new(),
        }
    }

    /// The channels that come from the first one.
    pub fn others(&self) -> impl Iterator<Item = u64> {
        self.channels.ids().filter(|id| *id != self.first)
    }

    /// Answers a message from `channel`, whose handle is closed or kept here.
    ///
    /// # Errors
    ///
    /// When the answer did not reach the client.
    pub fn answer<D: Device>(
        &mut self,
        files: &mut Files<D>,
        channel: u64,
        (header, body, moved): Message<'_>,
    ) -> Result<(), Error> {
        let is_file = self.channels.file(channel).is_some();
        let since = if is_file {
            open_file::SINCE
        } else {
            directory::SINCE
        };
        let session = self.sessions.entry(channel).or_default();
        let speaks = Speaks::levels(since, since);
        let accepted = if header.kind == wire::Kind::Request {
            protocol::accept(channel, session, header, body, speaks)
        } else {
            Ok(None)
        };
        let Ok(Some(level)) = accepted else {
            moved.into_iter().for_each(release);
            return accepted.map(drop);
        };
        let mut service = Service {
            files,
            channels: &mut self.channels,
            pairs: &mut self.kernel,
            now: NO_DATE,
        };
        let mut bytes = [0; MAX_MESSAGE];
        let mut handles = [0; 1];
        let answer = (&mut bytes[..], &mut handles[..]);
        let (len, count) = if is_file {
            answer_file(&mut service, channel, (header, body, moved), level, answer)
        } else {
            answer_directory(&mut service, channel, (header, body, moved), level, answer)
        }
        .map_err(|_| Error::BadCall)?;
        self.due.extend(self.channels.take_due());
        let given = (count == 1).then_some(handles[0]);
        if header.transaction == 0 {
            given.into_iter().for_each(release);
            return Ok(());
        }
        let sent = send(channel, bytes.get(..len).unwrap_or_default(), given);
        sent.map(drop)
            .inspect_err(|_| given.into_iter().for_each(release))
    }

    /// Forgets a channel whose client closed it.
    pub fn close(&mut self, channel: u64) {
        self.sessions.remove(&channel);
        self.due.retain(|due| *due != channel);
        for memory in self.channels.close(channel) {
            self.kernel.end(memory);
        }
        release(channel);
    }

    /// Tells the clients that watch what changed, and whether all could be told:
    /// one that does not take its messages is told later.
    pub fn tell(&mut self) -> bool {
        self.due.retain(|due| {
            let event = directory::Event::Changed(directory::ChangedEvent::default());
            let sent = protocol::send_with(*due, |bytes, handles| {
                event.encode(directory::SINCE, bytes, handles)
            });
            sent == Err(Error::WouldBlock)
        });
        self.due.is_empty()
    }
}

fn answer_directory<D: Device>(
    service: &mut Service<'_, D, Kernel>,
    channel: u64,
    (header, body, moved): Message<'_>,
    level: u32,
    answer: Answer<'_>,
) -> Result<(usize, usize), wire::Error> {
    let request = directory::Request::decode(header, body, moved.as_slice(), level);
    moved.into_iter().for_each(release);
    match request {
        Ok(request) => service.answer((channel, header), &request, answer),
        Err(error) => refuse(header, error, level, answer),
    }
}

/// Answers for a file, which keeps the handle of the memory that is lent.
fn answer_file<D: Device>(
    service: &mut Service<'_, D, Kernel>,
    channel: u64,
    (header, body, moved): Message<'_>,
    level: u32,
    answer: Answer<'_>,
) -> Result<(usize, usize), wire::Error> {
    match open_file::Request::decode(header, body, moved.as_slice(), level) {
        Ok(request) => service.answer_file((channel, header), &request, answer),
        Err(error) => {
            moved.into_iter().for_each(release);
            refuse(header, error, level, answer)
        }
    }
}

/// Answers a request that does not decode.
fn refuse(
    header: &Header,
    error: wire::Error,
    level: u32,
    (bytes, handles): Answer<'_>,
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
        Some([end, given])
    }

    fn close(&mut self, end: u64) {
        release(end);
    }
}

impl Memories for Kernel {
    fn size(&mut self, memory: u64) -> Option<u64> {
        if let Some(lent) = self.lent.get(&memory) {
            return Some(size(lent));
        }
        let lent = Shared::map_lent(memory).ok()?;
        let size = size(&lent);
        self.lent.insert(memory, lent);
        Some(size)
    }

    fn read(&mut self, memory: u64, at: u64, bytes: &mut [u8]) -> bool {
        let at = usize::try_from(at).unwrap_or(usize::MAX);
        let lent = self.lent.get(&memory);
        lent.is_some_and(|lent| lent.read_bytes(at, bytes) == bytes.len())
    }

    fn write(&mut self, memory: u64, at: u64, bytes: &[u8]) -> bool {
        let at = usize::try_from(at).unwrap_or(usize::MAX);
        let lent = self.lent.get(&memory);
        lent.is_some_and(|lent| lent.write_bytes(at, bytes) == bytes.len())
    }

    fn end(&mut self, memory: u64) {
        self.lent.remove(&memory);
        release(memory);
    }
}

fn size(lent: &Shared) -> u64 {
    core::mem::size_of_val(lent.words()) as u64
}
