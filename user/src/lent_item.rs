//! An item of a person's account that a program was lent, which the shell
//! serves to it as the `open_file` protocol serves a file.
//!
//! Attack: `mutants user/src/lent_item.rs`

use alloc::vec::Vec;
use core::fmt;

use adkos_crypto::Secret;
use adkos_protocols::open_file::{self as file, Failure, Request, Rights};
use adkos_wire::control::{Accepted, Session, Speaks};
use adkos_wire::{Bytes, Handle, Header, Kind, Text, Wire};

use crate::account::{self as accounts, GetRequest, MAX_ITEM, SetRequest};
use crate::client::{self, Client};
use crate::lending::{Lender, undecoded};
use crate::{Error, MAX_MESSAGE};

/// The most channels to an item that a program holds: its own, and one to
/// bytes that it sets aside to put in the place of those of the item.
pub const MAX_ENDS: usize = 2;

type Item = Secret<Vec<u8>>;

/// The shell's end of a channel to the item.
struct End {
    channel: u64,
    /// The bytes set aside, until they take the place of those of the item.
    aside: Option<Item>,
    session: Session,
}

impl fmt::Debug for End {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("End")
            .field("channel", &self.channel)
            .finish_non_exhaustive()
    }
}

/// The item, and the channels to it that the program holds.
#[derive(Debug)]
pub struct LentItem<'g> {
    name: &'g str,
    /// The channel to its account.
    account: u64,
    /// Another number after the bytes set aside take the place of its own.
    version: u64,
    ends: Vec<End>,
}

/// Answers on a channel to the item, if the request wants one.
struct Reply<'l, L> {
    lender: &'l L,
    channel: u64,
    is_wanted: bool,
}

impl<L: Lender> Client for Reply<'_, L> {
    fn answer(&self, message: &[u8], handle: Option<u64>) -> Result<(), Error> {
        if !self.is_wanted {
            return Err(Error::BadCall);
        }
        self.lender.answer_on(self.channel, message, handle)
    }

    fn release(&self, handle: u64) {
        self.lender.release(handle);
    }
}

impl<'g> LentItem<'g> {
    /// The item `name` of the account of the channel `account`.
    #[must_use]
    pub const fn new(name: &'g str, account: u64) -> Self {
        Self {
            name,
            account,
            version: 0,
            ends: Vec::new(),
        }
    }

    /// The shell's ends of the channels to it.
    pub fn channels(&self) -> impl Iterator<Item = u64> {
        self.ends.iter().map(|end| end.channel)
    }

    /// A new channel to it for the program, if there is such an item.
    pub fn open(&mut self, lender: &impl Lender) -> Option<u64> {
        self.get(lender).ok()?;
        self.lend(lender, None).ok()
    }

    /// Closes the shell's end of `channel`.
    pub fn close(&mut self, lender: &impl Lender, channel: u64) {
        self.ends.retain(|end| end.channel != channel);
        lender.release(channel);
    }

    /// Answers a message that came on `channel`.
    pub fn serve(&mut self, lender: &impl Lender, channel: u64, message: &[u8]) {
        let Ok((header, body)) = Header::decode(message) else {
            return;
        };
        let Some(at) = self.ends.iter().position(|end| end.channel == channel) else {
            return;
        };
        if (header.kind, header.protocol) != (Kind::Request, file::PROTOCOL) {
            return;
        }
        let reply = Reply {
            lender,
            channel,
            is_wanted: header.transaction != 0,
        };
        let speaks = Speaks::levels(file::SINCE, file::SINCE);
        let accepted = self
            .ends
            .get_mut(at)
            .map(|end| end.session.accept(header.method, body, speaks));
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a program that stops draining its channel only loses its own answers"
        )]
        let _ = match accepted {
            Some(Accepted::Hello(agreed)) => {
                client::answer(&reply, &header, agreed.as_ref().map_err(|code| *code), 0)
            }
            Some(Accepted::Serve(level)) => match Request::decode(&header, body, &[], level) {
                Ok(request) => self.answer(&reply, at, &header, &request),
                Err(error) => client::answer::<u32>(&reply, &header, Err(undecoded(error)), level),
            },
            None => Ok(()),
        };
    }

    fn answer<L: Lender>(
        &mut self,
        reply: &Reply<'_, L>,
        at: usize,
        header: &Header,
        request: &Request<'_>,
    ) -> Result<(), Error> {
        let lender = reply.lender;
        match request {
            Request::About(_) => tell(reply, header, &self.about(lender, at)),
            Request::Read(read) => match self.bytes(lender, at) {
                Ok(bytes) => {
                    let data = part(bytes.expose(), read.offset, read.most);
                    let response = file::ReadResponse::default().with_data(Bytes(data));
                    tell(reply, header, &Ok(response))
                }
                Err(failure) => tell::<file::ReadResponse<'_>>(reply, header, &Err(failure)),
            },
            Request::Write(write) => {
                let written = self.edit(lender, at, |bytes| put(bytes, write.offset, write.data.0));
                let told = written.map(|offset| file::WriteResponse::default().with_offset(offset));
                tell(reply, header, &told)
            }
            Request::Resize(resize) => {
                let resized = self.edit(lender, at, |bytes| cut(bytes, resize.size));
                tell(
                    reply,
                    header,
                    &resized.map(|()| file::ResizeResponse::default()),
                )
            }
            Request::Sync(_) => tell(reply, header, &Ok(file::SyncResponse::default())),
            Request::Aside(_) => self.set_aside(reply, at, header),
            Request::Place(_) => {
                let placed = self.place(lender, at);
                tell(
                    reply,
                    header,
                    &placed.map(|()| file::PlaceResponse::default()),
                )
            }
            _ => {
                let unknown = Err(adkos_wire::status::UNKNOWN_METHOD);
                client::answer::<u32>(reply, header, unknown, file::SINCE)
            }
        }
    }

    fn about(&self, lender: &impl Lender, at: usize) -> Result<file::AboutResponse, Failure> {
        let size = self.bytes(lender, at)?.expose().len() as u64;
        Ok(file::AboutResponse::default()
            .with_size(size)
            .with_rights(Rights::READ.union(Rights::WRITE))
            .with_version(self.version))
    }

    /// Gives a channel to an empty item that is set aside.
    fn set_aside<L: Lender>(
        &mut self,
        reply: &Reply<'_, L>,
        at: usize,
        header: &Header,
    ) -> Result<(), Error> {
        let lent = if self.aside(at).is_some() {
            Err(Failure::Refused)
        } else {
            self.lend(reply.lender, Some(Secret::new(Vec::new())))
        };
        let response =
            lent.map(|given| file::AsideResponse::default().with_file(Handle::new(given)));
        let told = tell(reply, header, &response);
        if let (Err(_), Ok(given)) = (told, lent) {
            reply.lender.release(given);
        }
        told
    }

    /// Puts the bytes set aside in the place of those of the item.
    fn place(&mut self, lender: &impl Lender, at: usize) -> Result<(), Failure> {
        let aside = self.aside(at).ok_or(Failure::Refused)?;
        self.set(lender, aside.expose())?;
        if let Some(end) = self.ends.get_mut(at) {
            end.aside = None;
        }
        self.version = self.version.wrapping_add(1);
        Ok(())
    }

    /// The program's end of a new channel, to the item or to what is set
    /// `aside`.
    fn lend(&mut self, lender: &impl Lender, aside: Option<Item>) -> Result<u64, Failure> {
        if self.ends.len() >= MAX_ENDS {
            return Err(Failure::Full);
        }
        let (channel, given) = lender.channel().ok_or(Failure::Full)?;
        self.ends.push(End {
            channel,
            aside,
            session: Session::default(),
        });
        Ok(given)
    }

    fn aside(&self, at: usize) -> Option<&Item> {
        self.ends.get(at)?.aside.as_ref()
    }

    /// The bytes of the item, or those set aside on the channel `at`.
    fn bytes(&self, lender: &impl Lender, at: usize) -> Result<Item, Failure> {
        match self.aside(at) {
            Some(aside) => Ok(Secret::new(aside.expose().clone())),
            None => self.get(lender),
        }
    }

    /// Changes the bytes of the item, or those set aside, with `change`.
    fn edit<T>(
        &mut self,
        lender: &impl Lender,
        at: usize,
        change: impl FnOnce(&mut Vec<u8>) -> Result<T, Failure>,
    ) -> Result<T, Failure> {
        let mut bytes = self.bytes(lender, at)?;
        let changed = change(bytes.expose_mut())?;
        match self.ends.get_mut(at).and_then(|end| end.aside.as_mut()) {
            Some(aside) => *aside = bytes,
            None => self.set(lender, bytes.expose())?,
        }
        Ok(changed)
    }

    fn get(&self, lender: &impl Lender) -> Result<Item, Failure> {
        let call = accounts::Request::Get(GetRequest::default().with_item(Text(self.name)));
        let mut reply: Secret<[u8; MAX_MESSAGE]> = Secret::unfilled();
        let mut slot = 0;
        let got: accounts::GetResponse<'_> = lender
            .account(self.account, &call, reply.expose_mut(), &mut slot)
            .map_err(failure)?;
        Ok(Secret::new(Vec::from(got.data.0)))
    }

    /// Items are UTF-8 text without NUL bytes.
    fn set(&self, lender: &impl Lender, bytes: &[u8]) -> Result<(), Failure> {
        let text = core::str::from_utf8(bytes)
            .ok()
            .filter(|text| !text.contains('\0'))
            .ok_or(Failure::BadValue)?;
        let set = SetRequest::default()
            .with_item(Text(self.name))
            .with_text(Text(text));
        let mut reply: Secret<[u8; MAX_MESSAGE]> = Secret::unfilled();
        let call = accounts::Request::Set(set);
        lender
            .account::<accounts::SetResponse>(self.account, &call, reply.expose_mut(), &mut 0)
            .map(drop)
            .map_err(failure)
    }
}

fn tell<'a, T: Wire<'a>>(
    reply: &impl Client,
    header: &Header,
    result: &Result<T, Failure>,
) -> Result<(), Error> {
    let result = result.as_ref().map_err(|failure| failure.value());
    client::answer(reply, header, result, file::SINCE)
}

/// At most `most` of `bytes` from `offset`, and none past their end.
fn part(bytes: &[u8], offset: u64, most: u32) -> &[u8] {
    let start = usize::try_from(offset).unwrap_or(usize::MAX);
    let rest = bytes.get(start..).unwrap_or_default();
    let most = usize::try_from(most).unwrap_or(usize::MAX);
    rest.get(..most).unwrap_or(rest)
}

/// Makes `bytes` hold `size`, with zeros past those they had.
fn cut(bytes: &mut Vec<u8>, size: u64) -> Result<(), Failure> {
    let size = usize::try_from(size).unwrap_or(usize::MAX);
    if size > MAX_ITEM {
        return Err(Failure::TooLarge);
    }
    bytes.resize(size, 0);
    Ok(())
}

/// Puts `data` in `bytes` at `offset`, or at the end, and tells where.
fn put(bytes: &mut Vec<u8>, offset: Option<u64>, data: &[u8]) -> Result<u64, Failure> {
    let had = bytes.len() as u64;
    let offset = offset.unwrap_or(had);
    let end = offset.saturating_add(data.len() as u64);
    cut(bytes, end.max(had))?;
    let start = usize::try_from(offset).map_err(|_| Failure::TooLarge)?;
    for (to, from) in bytes.iter_mut().skip(start).zip(data) {
        *to = *from;
    }
    Ok(offset)
}

/// What a program is told when the account does not do what was asked.
const fn failure(fault: accounts::Fault) -> Failure {
    match fault {
        accounts::Fault::Failed(accounts::Failure::NotFound) => Failure::Gone,
        accounts::Fault::Failed(accounts::Failure::Locked) => Failure::Refused,
        accounts::Fault::Failed(accounts::Failure::StorageFull) => Failure::NoRoom,
        _ => Failure::Failed,
    }
}

#[cfg(test)]
mod tests;
