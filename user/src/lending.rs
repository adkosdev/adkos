//! What the shell lends a program it runs: the one file, user's item or
//! network share its line names after `with`, and the time of day.
//!
//! Attack: `mutants user/src/lending.rs`, `fuzz serve_program`

use alloc::vec::Vec;

use adkos_protocols::program;
use adkos_protocols::time::Reading;
use adkos_shell::run::Grant;
use adkos_wire::control::{Accepted, Session};
use adkos_wire::{self as wire, Handle, Header, Kind, Wire, status};

use crate::account as accounts;
use crate::app::LENT;
use crate::client::{self, Client};
use crate::lent_item::LentItem;
use crate::lent_time::LentTime;
use crate::{Error, MAX_MESSAGE, socket};

/// The program's channel, and the services the shell reaches for it.
pub trait Lender: Client {
    /// Sends `request` on an account's `session` and decodes its answer as
    /// `T`.
    fn account<'b, T: Wire<'b>>(
        &self,
        session: u64,
        request: &accounts::Request<'_>,
        reply: &'b mut [u8; MAX_MESSAGE],
        slot: &'b mut u64,
    ) -> Result<T, accounts::Fault>;
    /// The program's channel to the shell.
    fn own(&self) -> u64;
    /// Both ends of a new channel.
    fn channel(&self) -> Option<(u64, u64)>;
    /// As [`Client::answer`], on another `channel` that the program holds.
    fn answer_on(&self, channel: u64, message: &[u8], handle: Option<u64>) -> Result<(), Error>;
    /// A new channel to the network service, with a share of the shell's.
    fn network(&self) -> Option<u64>;
    /// What the time service tells, if there is one.
    fn time(&self) -> Option<Reading>;
}

/// What the line lends the program.
#[derive(Debug)]
enum Loan<'g> {
    /// The channel to an open file, until the program takes it.
    File(Option<u64>),
    /// An item, and whether the program took it.
    Item(LentItem<'g>, bool),
    Network,
}

/// What one program was lent, and what it agreed to speak with each service.
#[derive(Debug)]
pub struct Lent<'g, L> {
    lender: L,
    /// The program's channel to the shell, until it closes it.
    own: Option<u64>,
    loan: Option<Loan<'g>>,
    /// The last channel to the time that it asked for, until it closes it.
    time: Option<LentTime>,
    program: Session,
    sockets: Session,
}

impl<'g, L: Lender> Lent<'g, L> {
    /// Nothing asked yet by a program lent `grant`: the open `file`, or an
    /// item reached through the account's session `user`, if it is unlocked.
    pub fn new(lender: L, grant: Option<&Grant<'g>>, file: Option<u64>, user: Option<u64>) -> Self {
        let loan = match (grant, user) {
            (Some(Grant::File(_)), _) => Some(Loan::File(file)),
            (Some(Grant::Item(name)), Some(user)) => {
                Some(Loan::Item(LentItem::new(name, user), false))
            }
            (Some(Grant::Network), _) => Some(Loan::Network),
            (Some(Grant::Item(_)), None) | (None, _) => None,
        };
        Self {
            own: Some(lender.own()),
            lender,
            loan,
            time: None,
            program: Session::default(),
            sockets: Session::default(),
        }
    }

    /// The program's channel and the services reached for it.
    pub const fn lender(&self) -> &L {
        &self.lender
    }

    /// The channels that the program asks on: its own, and those of an
    /// item and of the time.
    pub fn channels(&self) -> Vec<u64> {
        let item = match &self.loan {
            Some(Loan::Item(item, _)) => Some(item.channels()),
            _ => None,
        };
        self.own
            .into_iter()
            .chain(item.into_iter().flatten())
            .chain(self.time.as_ref().map(LentTime::channel))
            .collect()
    }

    /// Closes what the program did not take, and what it was served here.
    pub fn close(&mut self) {
        match self.loan.take() {
            Some(Loan::File(Some(file))) => self.lender.release(file),
            Some(Loan::Item(item, _)) => item.channels().for_each(|end| self.lender.release(end)),
            _ => {}
        }
        self.close_time();
    }

    fn close_time(&mut self) {
        if let Some(time) = self.time.take() {
            self.lender.release(time.channel());
        }
    }

    /// Whether `channel` is the one to the time.
    fn is_time(&self, channel: u64) -> bool {
        self.time
            .as_ref()
            .is_some_and(|time| time.channel() == channel)
    }

    /// Forgets one of [`Self::channels`], which the program closed.
    pub fn closed(&mut self, channel: u64) {
        if self.own == Some(channel) {
            self.own = None;
        } else if self.is_time(channel) {
            self.close_time();
        } else if let Some(Loan::Item(item, _)) = &mut self.loan {
            item.close(&self.lender, channel);
        }
    }

    /// Answers `message`, which came on one of [`Self::channels`], with no more
    /// than the program's grant allows. No request brings a handle, so `moved`
    /// is closed.
    pub fn serve(&mut self, channel: u64, message: &[u8], moved: Option<u64>) {
        if let Some(moved) = moved {
            self.lender.release(moved);
        }
        if self.own == Some(channel) {
            self.serve_own(message);
        } else if let Some(time) = self.time.as_mut().filter(|time| time.channel() == channel) {
            time.serve(&self.lender, message);
        } else if let Some(Loan::Item(item, _)) = &mut self.loan {
            item.serve(&self.lender, channel, message);
        }
    }

    /// Answers `message` on the program's own channel.
    fn serve_own(&mut self, message: &[u8]) {
        let Ok((header, body)) = Header::decode(message) else {
            return;
        };
        if header.kind != Kind::Request {
            return;
        }
        let (session, speaks) = match header.protocol {
            program::PROTOCOL => (&mut self.program, program::speaks::<{ program::SINCE }>()),
            socket::PROTOCOL => (&mut self.sockets, socket::speaks::<{ socket::SINCE }>()),
            _ => return,
        };
        match session.accept(header.method, body, speaks) {
            Accepted::Hello(agreed) => {
                self.tell(&header, agreed.as_ref().map_err(|code| *code), 0);
            }
            Accepted::Serve(level) if header.protocol == program::PROTOCOL => {
                self.serve_program(&header, body, level);
            }
            Accepted::Serve(level) => self.serve_socket(&header, body, level),
        }
    }

    /// Hands the program what it was lent, or says that it has none.
    fn serve_program(&mut self, header: &Header, body: &[u8], level: u32) {
        let absent = Err(program::Failure::Absent.value());
        let lent = match program::Request::decode(header, body, &[], level) {
            Ok(program::Request::Time(_)) => return self.serve_time((header, level)),
            Ok(program::Request::Lent(lent)) if lent.name.0 == LENT => {
                self.take().map_err(program::Failure::value)
            }
            Ok(
                program::Request::Lent(_)
                | program::Request::Directory(_)
                | program::Request::Stream(_),
            ) => absent,
            Ok(_) => Err(status::UNKNOWN_METHOD),
            Err(error) => Err(undecoded(error)),
        };
        self.hand((header, level), lent, |object| {
            program::LentResponse::default().with_object(object)
        });
    }

    /// Hands the program a channel to the time, in the place of the one before,
    /// which stays if there is no other.
    fn serve_time(&mut self, asked: (&Header, u32)) {
        let opened = LentTime::open(&self.lender).map(|(time, given)| {
            self.close_time();
            self.time = Some(time);
            given
        });
        let given = opened.ok_or(program::Failure::Absent.value());
        self.hand(asked, given, |time| {
            program::TimeResponse::default().with_time(time)
        });
    }

    /// The program's channel to the file or the item it was lent.
    fn take(&mut self) -> Result<u64, program::Failure> {
        match &mut self.loan {
            Some(Loan::File(file)) => file.take().ok_or(program::Failure::Taken),
            Some(Loan::Item(_, true)) => Err(program::Failure::Taken),
            Some(Loan::Item(item, is_taken)) => {
                let given = item.open(&self.lender).ok_or(program::Failure::Absent)?;
                *is_taken = true;
                Ok(given)
            }
            Some(Loan::Network) | None => Err(program::Failure::Absent),
        }
    }

    /// Answers a `socket` request: `network` gets a channel of its own to
    /// the network service when the program was lent it.
    fn serve_socket(&self, header: &Header, body: &[u8], level: u32) {
        let refused = socket::Failure::Refused.value();
        let lent = match socket::Request::decode(header, body, &[], level) {
            Ok(socket::Request::Network(_)) if matches!(self.loan, Some(Loan::Network)) => {
                self.lender.network().ok_or(refused)
            }
            Ok(_) => Err(refused),
            Err(error) => Err(undecoded(error)),
        };
        self.hand((header, level), lent, |channel| {
            socket::NetworkResponse::default().with_channel(channel)
        });
    }

    /// Answers with the handle `lent` in what `response` makes of it, and
    /// closes the handle if it does not reach the program.
    fn hand<'a, T: Wire<'a>, H>(
        &self,
        (header, level): (&Header, u32),
        lent: Result<u64, u32>,
        response: impl FnOnce(Handle<H>) -> T,
    ) {
        match lent {
            Ok(handle) => {
                let response = response(Handle::new(handle));
                if self.answer(header, Ok(&response), level).is_err() {
                    self.lender.release(handle);
                }
            }
            Err(code) => self.tell::<u32>(header, Err(code), 0),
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
        client::answer(&self.lender, request, result, level)
    }
}

/// The status that answers a request that did not decode.
pub(crate) const fn undecoded(error: wire::Error) -> u32 {
    match error {
        wire::Error::Method => status::UNKNOWN_METHOD,
        _ => status::BAD_MESSAGE,
    }
}

#[cfg(test)]
pub(crate) mod tests;
