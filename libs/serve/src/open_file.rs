//! The protocol of an open file, served by `files` over an `adkfs` volume, where
//! each write is on the disk once it is answered, or once the file made aside that
//! it was to is placed.
//!
//! Attack: `fuzz serve_directory`

use alloc::vec;

use adkos_fs::v7::BLOCK;
use adkos_fs::v7::inode::Inode;
use adkos_fs::v7::volume::{Device, Error};
use adkos_protocols::open_file::{
    AboutResponse, AsideResponse, DateRequest, DateResponse, Failure, LendMemoryResponse,
    LendRequest, LendResponse, MAX_DATA, PlaceResponse, ReadIntoRequest, ReadIntoResponse,
    ReadRequest, ReadResponse, Request, ResizeRequest, ResizeResponse, Rights, SyncResponse,
    TakeBackRequest, TakeBackResponse, WriteFromRequest, WriteFromResponse, WriteRequest,
    WriteResponse,
};
use adkos_wire::{self as wire, Bytes, Handle, Header, Wire, status};

use crate::channels::{Aside, File};
use crate::directory::{Pairs, Service};

/// The most bytes that a call moves to or from memory that was lent.
pub const MAX_MOVED: u32 = 1 << 20;

/// How many blocks of them are moved at once.
const MOVED_BLOCKS: usize = 16;

/// The memory that clients lend.
pub trait Memories {
    /// The bytes of `memory`, unless it cannot be used for as long as the client
    /// lends it.
    fn size(&mut self, memory: u64) -> Option<u64>;
    /// Copies what `memory` holds from `at` on; false when it does not reach.
    fn read(&mut self, memory: u64, at: u64, bytes: &mut [u8]) -> bool;
    /// Copies `bytes` to `memory` from `at` on; false when they do not fit.
    fn write(&mut self, memory: u64, at: u64, bytes: &[u8]) -> bool;
    /// Lets go of it.
    fn end(&mut self, memory: u64);
}

impl<D: Device, P: Pairs + Memories> Service<'_, D, P> {
    /// Answers `request`, which came with `header` on `channel`, into `bytes`
    /// and `handles`, and returns how many of each it used.
    ///
    /// # Errors
    ///
    /// When there is no room for the answer.
    pub fn answer_file(
        &mut self,
        (channel, header): (u64, &Header),
        request: &Request<'_>,
        answer: (u32, &mut [u8], &mut [u64]),
    ) -> Result<(usize, usize), wire::Error> {
        let (file, inode) = match self.opened(channel) {
            Ok(opened) => opened,
            Err(failure) => {
                if let Request::LendMemory(lend) = request {
                    self.pairs.end(lend.memory.raw());
                }
                return reply::<SyncResponse>(header, &Err(failure), answer);
            }
        };
        match request {
            Request::About(_) => reply(header, &Ok(about(file, &inode)), answer),
            Request::Read(read) => {
                let mut data = [0; MAX_DATA];
                reply(header, &self.read(file, *read, &mut data), answer)
            }
            Request::Write(write) => reply(header, &self.write(file, &inode, write), answer),
            Request::Sync(_) => reply(header, &Ok(SyncResponse::default()), answer),
            Request::Resize(resize) => reply(header, &self.resize(file, *resize), answer),
            Request::Date(date) => reply(header, &self.date(file, *date), answer),
            Request::LendMemory(lend) => {
                reply(header, &self.lend_memory(file, lend.memory.raw()), answer)
            }
            Request::TakeBack(region) => reply(header, &self.take_back(file, *region), answer),
            Request::ReadInto(read) => reply(header, &self.read_into(file, &inode, *read), answer),
            Request::WriteFrom(write) => {
                reply(header, &self.write_from(file, &inode, *write), answer)
            }
            Request::Aside(_) => reply(header, &self.aside(file), answer),
            Request::Place(_) => reply(header, &self.put_in_place(file), answer),
            Request::Lend(lend) => reply(header, &self.lend(file, *lend), answer),
            _ => {
                let unknown = Err::<&u32, _>(status::UNKNOWN_METHOD);
                wire::answer(header, unknown, answer.0, answer.1, answer.2)
            }
        }
    }

    /// Forgets a channel that closed, to a file or to a directory.
    pub fn close(&mut self, channel: u64) {
        let closed = self.channels.close(channel);
        for memory in closed.lent {
            self.pairs.end(memory);
        }
        if let Some(aside) = closed.aside {
            self.files.drop_aside(aside);
        }
        self.pairs.close(channel);
    }

    /// The file of `channel`, which is still there.
    fn opened(&mut self, channel: u64) -> Result<(File, Inode), Failure> {
        let file = self.channels.file(channel).ok_or(Failure::Gone)?;
        let inode = self.files.open(file.owner).map_err(failure)?;
        Ok((file, inode))
    }

    fn read<'b>(
        &mut self,
        file: File,
        read: ReadRequest,
        data: &'b mut [u8; MAX_DATA],
    ) -> Result<ReadResponse<'b>, Failure> {
        allow(file, Rights::READ)?;
        let most = usize::try_from(read.most).unwrap_or(MAX_DATA).min(MAX_DATA);
        let data = data.get_mut(..most).ok_or(Failure::Failed)?;
        let len = self.files.read(file.owner, read.offset, data);
        let data = data.get(..len.map_err(failure)?).ok_or(Failure::Failed)?;
        Ok(ReadResponse::default().with_data(Bytes(data)))
    }

    fn write(
        &mut self,
        file: File,
        inode: &Inode,
        write: &WriteRequest<'_>,
    ) -> Result<WriteResponse, Failure> {
        allow(file, Rights::WRITE)?;
        let offset = write.offset.unwrap_or(inode.size);
        self.put(file, offset, write.data.0)?;
        Ok(WriteResponse::default().with_offset(offset))
    }

    /// Writes `data` at `offset`. When the volume has no room for a copy of it,
    /// and it goes over all that a small file holds, it is written where that
    /// was: what counts wrong passwords goes on in a full volume.
    fn put(&mut self, file: File, offset: u64, data: &[u8]) -> Result<(), Failure> {
        let mut written = self.files.write(file.owner, offset, data, self.now);
        if written == Err(Error::Full) && offset == 0 && file.aside.is_none() {
            let inode = self.files.open(file.owner).map_err(failure)?;
            if inode.size <= data.len() as u64 {
                written = self.files.replace(file.owner, data, self.now);
            }
        }
        self.channels.written(file.owner);
        written.map_err(failure)
    }

    fn resize(&mut self, file: File, resize: ResizeRequest) -> Result<ResizeResponse, Failure> {
        allow(file, Rights::WRITE)?;
        let resized = self.files.resize(file.owner, resize.size, self.now);
        resized.map_err(failure)?;
        self.channels.written(file.owner);
        Ok(ResizeResponse::default())
    }

    fn date(&mut self, file: File, date: DateRequest) -> Result<DateResponse, Failure> {
        allow(file, Rights::WRITE)?;
        let dated = self.files.set_date(file.owner, date.modified, self.now);
        dated.map_err(failure)?;
        self.channels.written(file.owner);
        Ok(DateResponse::default())
    }

    fn lend_memory(&mut self, file: File, memory: u64) -> Result<LendMemoryResponse, Failure> {
        let region = if self.pairs.size(memory).is_some() {
            let region = self.channels.lend_memory(file.channel, memory);
            region.ok_or(Failure::Full)
        } else {
            Err(Failure::Refused)
        };
        if region.is_err() {
            self.pairs.end(memory);
        }
        let region = region?;
        Ok(LendMemoryResponse::default().with_region(region))
    }

    fn take_back(
        &mut self,
        file: File,
        asked: TakeBackRequest,
    ) -> Result<TakeBackResponse, Failure> {
        let memory = self.channels.take_back(file.channel, asked.region);
        self.pairs.end(memory.ok_or(Failure::BadValue)?);
        Ok(TakeBackResponse::default())
    }

    fn read_into(
        &mut self,
        file: File,
        inode: &Inode,
        read: ReadIntoRequest,
    ) -> Result<ReadIntoResponse, Failure> {
        allow(file, Rights::READ)?;
        let memory = self.reaching(file, (read.region, read.at), read.most)?;
        let left = inode.size.saturating_sub(read.offset);
        let most = left.min(read.most.min(MAX_MOVED).into());
        let mut buffer = vec![[0; BLOCK]; MOVED_BLOCKS];
        for done in (0..most).step_by(buffer.as_flattened().len()) {
            let bytes = first(&mut buffer, most.saturating_sub(done));
            let from = read.offset.saturating_add(done);
            let count = self.files.read(file.owner, from, bytes).map_err(failure)?;
            let bytes = bytes.get(..count).unwrap_or_default();
            if !self
                .pairs
                .write(memory, read.at.saturating_add(done), bytes)
            {
                return Err(Failure::BadValue);
            }
        }
        let read = u32::try_from(most).map_err(|_| Failure::Failed)?;
        Ok(ReadIntoResponse::default().with_read(read))
    }

    fn write_from(
        &mut self,
        file: File,
        inode: &Inode,
        write: WriteFromRequest,
    ) -> Result<WriteFromResponse, Failure> {
        allow(file, Rights::WRITE)?;
        if write.length > MAX_MOVED {
            return Err(Failure::BadValue);
        }
        let memory = self.reaching(file, (write.region, write.at), write.length)?;
        let offset = write.offset.unwrap_or(inode.size);
        let mut buffer = vec![[0; BLOCK]; MOVED_BLOCKS];
        let length = u64::from(write.length);
        for done in (0..length).step_by(buffer.as_flattened().len()) {
            let bytes = first(&mut buffer, length.saturating_sub(done));
            if !self
                .pairs
                .read(memory, write.at.saturating_add(done), bytes)
            {
                return Err(Failure::BadValue);
            }
            self.put(file, offset.saturating_add(done), bytes)?;
        }
        Ok(WriteFromResponse::default().with_offset(offset))
    }

    /// The memory of a region, which has `length` bytes from `at` on.
    fn reaching(
        &mut self,
        file: File,
        (region, at): (u32, u64),
        length: u32,
    ) -> Result<u64, Failure> {
        let memory = self.channels.memory(file.channel, region);
        let memory = memory.ok_or(Failure::BadValue)?;
        let size = self.pairs.size(memory).unwrap_or(0);
        match at.checked_add(length.into()) {
            Some(end) if end <= size => Ok(memory),
            _ => Err(Failure::BadValue),
        }
    }

    fn lend(&mut self, file: File, lend: LendRequest) -> Result<LendResponse, Failure> {
        allow(file, lend.rights)?;
        let [channel, given] = self.pair_below(file)?;
        self.channels.lend_file(file.channel, channel, lend.rights);
        Ok(LendResponse::default().with_file(Handle::new(given)))
    }

    /// Both ends of a channel that comes from the one of `file`, which has room
    /// for it.
    fn pair_below(&mut self, file: File) -> Result<[u64; 2], Failure> {
        let has_room = self.channels.has_room(file.channel, None);
        let pair = has_room.then(|| self.pairs.pair()).flatten();
        pair.ok_or(Failure::Full)
    }

    fn aside(&mut self, file: File) -> Result<AsideResponse, Failure> {
        allow(file, Rights::WRITE)?;
        if file.aside.is_some() {
            return Err(Failure::Refused);
        }
        let [channel, given] = self.pair_below(file)?;
        let made = match self.files.make_aside(self.now) {
            Ok(made) => made,
            Err(error) => {
                self.pairs.close(channel);
                self.pairs.close(given);
                return Err(failure(error));
            }
        };
        self.channels.lend_aside(file, channel, made);
        Ok(AsideResponse::default().with_file(Handle::new(given)))
    }

    fn put_in_place(&mut self, file: File) -> Result<PlaceResponse, Failure> {
        let Some(Aside::For(target)) = file.aside else {
            return Err(Failure::Refused);
        };
        let placed = if let Some(owner) = target {
            let placed = self.files.place(file.owner, owner, self.now);
            placed.map(|()| owner)
        } else {
            let place = self.channels.place(file.channel);
            let (directory, name) = place.ok_or(Failure::Gone)?;
            let name = name.as_bytes();
            self.files.place_in(file.owner, directory, name, self.now)
        };
        match placed {
            Ok(owner) => self.channels.placed(file.channel, owner),
            Err(Error::Device) => self.channels.replaced(file.channel, target),
            Err(_) => {}
        }
        placed.map_err(failure)?;
        Ok(PlaceResponse::default())
    }
}

/// The first `most` bytes of `buffer`, or all of them.
fn first(buffer: &mut [[u8; BLOCK]], most: u64) -> &mut [u8] {
    let bytes = buffer.as_flattened_mut();
    let len = usize::try_from(most).map_or(bytes.len(), |most| most.min(bytes.len()));
    bytes.get_mut(..len).unwrap_or_default()
}

fn about(file: File, inode: &Inode) -> AboutResponse {
    AboutResponse::default()
        .with_size(inode.size)
        .with_modified(inode.content_changed)
        .with_rights(file.rights)
        .with_version(file.version)
}

/// Refuses `rights` that the channel lacks.
fn allow(file: File, rights: Rights) -> Result<(), Failure> {
    if file.rights.contains(rights) {
        Ok(())
    } else {
        Err(Failure::Refused)
    }
}

fn reply<'v, T: Wire<'v>>(
    header: &Header,
    result: &Result<T, Failure>,
    (level, bytes, handles): (u32, &mut [u8], &mut [u64]),
) -> Result<(usize, usize), wire::Error> {
    let result = result.as_ref().map_err(|failure| failure.value());
    wire::answer(header, result, level, bytes, handles)
}

pub(crate) const fn failure(error: Error) -> Failure {
    match error {
        Error::NotFound => Failure::Gone,
        Error::Full => Failure::NoRoom,
        Error::TooManyAside => Failure::Full,
        Error::Exists => Failure::Exists,
        Error::ReadOnly => Failure::ReadOnly,
        Error::TooLarge => Failure::TooLarge,
        Error::WrongContent => Failure::Refused,
        _ => Failure::Failed,
    }
}
