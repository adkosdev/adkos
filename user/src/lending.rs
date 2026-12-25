//! What the shell lends a program it runs: the one file, user's item or
//! network share its line names after `with`, and nothing else.
//!
//! Attack: `mutants user/src/lending.rs`

use alloc::vec::Vec;

use adkos_crypto::Secret;
use adkos_wire::control::{Accepted, Session, Speaks};
use adkos_wire::{self as wire, Bytes, Handle, Header, Kind, Text, Wire, status};

use crate::account::{self as accounts, GetRequest, SetRequest, WriteRequest};
use crate::{Error, MAX_MESSAGE, file, socket};

const DENIED: u32 = file::Failure::Denied.value();

/// The program's channel, and the services the shell reaches for it.
pub trait Lender {
    /// Sends `message` to the program. A `handle` that goes with it stays
    /// with the shell when this fails.
    fn answer(&self, message: &[u8], handle: Option<u64>) -> Result<(), Error>;
    /// Sends `request` on an account's `session` and decodes its answer as
    /// `T`.
    fn account<'b, T: Wire<'b>>(
        &self,
        session: u64,
        request: &accounts::Request<'_>,
        reply: &'b mut [u8; MAX_MESSAGE],
        slot: &'b mut u64,
    ) -> Result<T, accounts::Fault>;
    /// Sends `request`, with the handle in it, to the files service and gives
    /// its answer as it came: header, body and handle. The handle in it stays
    /// with the shell when this fails.
    fn files<'b>(
        &self,
        request: &file::Request<'_>,
        reply: &'b mut [u8; MAX_MESSAGE],
    ) -> Result<(Header, &'b [u8], Option<u64>), Error>;
    /// A new channel to the network service, with a share of the shell's.
    fn network(&self) -> Option<u64>;
    fn release(&self, handle: u64);
}

/// What one program was lent, and what it agreed to speak with each service.
#[derive(Debug)]
pub struct Lent<'g, L> {
    lender: L,
    grant: Option<&'g str>,
    /// The session of the account `grant` names, while it is unlocked.
    user: Option<u64>,
    files: Session,
    sockets: Session,
}

impl<'g, L: Lender> Lent<'g, L> {
    /// Nothing asked yet by a program lent `grant`, whose item, if it is
    /// one, is reached through the account's session `user`.
    pub fn new(lender: L, grant: Option<&'g str>, user: Option<u64>) -> Self {
        Self {
            lender,
            grant,
            user,
            files: Session::default(),
            sockets: Session::default(),
        }
    }

    /// The program's channel and the services reached for it.
    pub const fn lender(&self) -> &L {
        &self.lender
    }

    /// Answers `message` from the program with no more than its grant
    /// allows. The handle `moved` that came with it goes on to the files
    /// service with a `map` that succeeds, and is closed otherwise.
    pub fn serve(&mut self, message: &[u8], moved: Option<u64>) {
        let passed_on = self.served(message, moved);
        if let Some(moved) = moved.filter(|_| !passed_on) {
            self.lender.release(moved);
        }
    }

    /// Answers `message` and says whether `moved` went on to the files
    /// service.
    fn served(&mut self, message: &[u8], moved: Option<u64>) -> bool {
        let Ok((header, body)) = Header::decode(message) else {
            return false;
        };
        if header.kind != Kind::Request {
            return false;
        }
        let (session, since) = match header.protocol {
            file::PROTOCOL => (&mut self.files, file::SINCE),
            socket::PROTOCOL => (&mut self.sockets, socket::SINCE),
            _ => return false,
        };
        match session.accept(header.method, body, Speaks::levels(since, since)) {
            Accepted::Hello(agreed) => {
                self.tell(&header, agreed.as_ref().map_err(|code| *code), 0);
                false
            }
            Accepted::Serve(level) if header.protocol == file::PROTOCOL => {
                self.serve_file(&header, body, level, moved)
            }
            Accepted::Serve(level) => {
                self.serve_socket(&header, body, level);
                false
            }
        }
    }

    /// Answers a file request, and says whether `moved` went on to the files
    /// service.
    fn serve_file(&self, header: &Header, body: &[u8], level: u32, moved: Option<u64>) -> bool {
        let request = file::Request::decode(header, body, moved.as_slice(), level);
        let maps = matches!(request, Ok(file::Request::Map(_)));
        let served = request
            .map_err(undecoded)
            .and_then(|request| self.on_grant(header, request));
        if let Err(code) = served {
            self.refuse(header, code);
        }
        maps && served.is_ok()
    }

    /// Does `request` on what the launch lent: `/user/<name>/<item>` through
    /// that account's session, `/file<path>` through the files service.
    fn on_grant(&self, header: &Header, request: file::Request<'_>) -> Result<(), u32> {
        let grant = self.grant.ok_or(DENIED)?;
        if !adkos_serve::file::path(&request).is_empty() {
            return Err(DENIED);
        }
        if let Some(path) = grant.strip_prefix("/file") {
            return self.forward(header, path, request);
        }
        let (_, item) = grant
            .strip_prefix("/user/")
            .and_then(|rest| rest.split_once('/'))
            .ok_or(DENIED)?;
        self.on_item(header, self.user.ok_or(DENIED)?, item, &request)
    }

    /// Reads, sets or writes an account's `item`, which the program sees as
    /// a file, through the account's `session`.
    fn on_item(
        &self,
        header: &Header,
        session: u64,
        item: &str,
        request: &file::Request<'_>,
    ) -> Result<(), u32> {
        let item = Text(item);
        let call = match request {
            file::Request::Get(get) => return self.get_item(header, session, item, get.offset),
            file::Request::Set(set) => accounts::Request::Set(
                SetRequest::default()
                    .with_item(item)
                    .with_text(text(set.data.0)?),
            ),
            file::Request::Write(write) => accounts::Request::Write(
                WriteRequest::default()
                    .with_item(item)
                    .with_offset(write.offset)
                    .with_text(text(write.data.0)?),
            ),
            _ => return Err(DENIED),
        };
        let mut reply: Secret<[u8; MAX_MESSAGE]> = Secret::unfilled();
        self.lender
            .account::<accounts::SetResponse>(session, &call, reply.expose_mut(), &mut 0)
            .map_err(|_| DENIED)?;
        self.answer_file(header, &file::SetResponse::default())
    }

    /// Answers with the bytes of an account's `item` from `offset` on.
    fn get_item(
        &self,
        header: &Header,
        session: u64,
        item: Text<'_, { accounts::MAX_NAME }>,
        offset: u64,
    ) -> Result<(), u32> {
        let call = accounts::Request::Get(GetRequest::default().with_item(item));
        let mut reply: Secret<[u8; MAX_MESSAGE]> = Secret::unfilled();
        let mut slot = 0;
        let got: accounts::GetResponse<'_> = self
            .lender
            .account(session, &call, reply.expose_mut(), &mut slot)
            .map_err(|_| DENIED)?;
        let rest = usize::try_from(offset)
            .ok()
            .and_then(|start| got.data.0.get(start..))
            .ok_or(file::Failure::TooLarge.value())?;
        let response = file::GetResponse::default().with_data(Bytes(rest));
        self.answer_file(header, &response)
    }

    /// Passes `request` on to the files service with the lent `path` in place
    /// of its empty one, and its answer back with the program's transaction.
    fn forward(&self, header: &Header, path: &str, request: file::Request<'_>) -> Result<(), u32> {
        let path = Text(path);
        let request = match request {
            file::Request::Get(get) => file::Request::Get(get.with_path(path)),
            file::Request::Set(set) => file::Request::Set(set.with_path(path)),
            file::Request::Write(write) => file::Request::Write(write.with_path(path)),
            file::Request::Map(map) => file::Request::Map(map.with_path(path)),
            _ => return Err(DENIED),
        };
        let mut reply: Secret<[u8; MAX_MESSAGE]> = Secret::unfilled();
        let (answer, body, handle) = self
            .lender
            .files(&request, reply.expose_mut())
            .map_err(|_| file::Failure::Device.value())?;
        let relayed = Header {
            transaction: header.transaction,
            ..answer
        };
        let mut message = Secret::new(Vec::from(relayed.encode()));
        message.expose_mut().extend_from_slice(body);
        let sent = header.transaction != 0 && self.lender.answer(message.expose(), handle).is_ok();
        if let Some(handle) = handle.filter(|_| !sent) {
            self.lender.release(handle);
        }
        Ok(())
    }

    /// Answers a `socket` request: `network` gets a channel of its own to
    /// the network service when the program was lent `/net`.
    fn serve_socket(&self, header: &Header, body: &[u8], level: u32) {
        let refused = socket::Failure::Refused.value();
        let lent = match socket::Request::decode(header, body, &[], level) {
            Ok(socket::Request::Network(_)) if self.grant == Some("/net") => {
                self.lender.network().ok_or(refused)
            }
            Ok(_) => Err(refused),
            Err(error) => Err(undecoded(error)),
        };
        match lent {
            Ok(channel) => {
                let response =
                    socket::NetworkResponse::default().with_channel(Handle::new(channel));
                if header.transaction == 0
                    || self.answer(header, Ok(&response), socket::SINCE).is_err()
                {
                    self.lender.release(channel);
                }
            }
            Err(code) => self.refuse(header, code),
        }
    }

    /// Answers a file request that got `response`, unless it wants no answer.
    fn answer_file<'a, T: Wire<'a>>(&self, header: &Header, response: &T) -> Result<(), u32> {
        if header.transaction == 0 {
            return Ok(());
        }
        self.answer(header, Ok(response), file::SINCE)
            .map_err(|_| DENIED)
    }

    /// Answers with the error `code`, unless the request wants no answer.
    fn refuse(&self, header: &Header, code: u32) {
        if header.transaction != 0 {
            self.tell::<u32>(header, Err(code), 0);
        }
    }

    /// Answers as [`answer`](Self::answer) with nothing to undo when it
    /// fails.
    fn tell<'a, T: Wire<'a>>(&self, request: &Header, result: Result<&T, u32>, level: u32) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a program that stops draining its channel only loses its own answers"
        )]
        let _ = self.answer(request, result, level);
    }

    /// Answers `request` with `result` at `level`. The handle in it stays
    /// with the shell when this fails.
    fn answer<'a, T: Wire<'a>>(
        &self,
        request: &Header,
        result: Result<&T, u32>,
        level: u32,
    ) -> Result<(), Error> {
        let mut message: Secret<[u8; MAX_MESSAGE]> = Secret::unfilled();
        let mut handles = [0; 1];
        let reply = |kind| Header { kind, ..*request };
        let bytes = message.expose_mut();
        let (len, count) = match result {
            Ok(value) => wire::message(reply(Kind::Response), value, level, bytes, &mut handles),
            Err(code) => wire::message(reply(Kind::Error), &code, level, bytes, &mut handles),
        }
        .map_err(|_| Error::BadCall)?;
        let message = message.expose().get(..len).ok_or(Error::BadCall)?;
        self.lender
            .answer(message, (count == 1).then_some(handles[0]))
    }
}

/// The status that answers a request that did not decode.
const fn undecoded(error: wire::Error) -> u32 {
    match error {
        wire::Error::Method => status::UNKNOWN_METHOD,
        _ => status::BAD_MESSAGE,
    }
}

/// Text a program writes to an account's item: UTF-8 without NUL bytes.
fn text<const N: usize>(data: &[u8]) -> Result<Text<'_, N>, u32> {
    core::str::from_utf8(data)
        .ok()
        .filter(|text| !text.contains('\0'))
        .map(Text)
        .ok_or(DENIED)
}

#[cfg(test)]
mod tests;
