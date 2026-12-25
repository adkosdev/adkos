//! The steps of a line on a user at the shell and of opening the disk: what
//! each asks the person, what it asks of the users service then, and the one
//! account unlocked at the console.
//!
//! Attack: `mutants user/src/account_steps.rs`

use alloc::string::String;
use core::fmt;

use adkos_console::MAX_LINE;
use adkos_crypto::Secret;
use adkos_shell::danger::Care;
use adkos_shell::{Account, Escaped, Request};
use adkos_wire::{Text, Wire};
use zeroize::Zeroize;

use crate::account::{self as accounts, Failure, Fault};
use crate::account_line::{ItemStep, call_for, is_item, item_step, replaces};
use crate::prompt::{Console, ask_new, ask_secret, confirmed, removal_confirmed};
use crate::{Error, MAX_MESSAGE};

/// The users service, and the sessions it answers.
pub trait Users {
    /// Sends `request` on the account's `session`, or on the service's own
    /// channel without one, and decodes its answer as `T`.
    fn call<'b, T: Wire<'b>>(
        &self,
        session: Option<u64>,
        request: &accounts::Request<'_>,
        reply: &'b mut [u8; MAX_MESSAGE],
        slot: &'b mut u64,
    ) -> Result<T, Fault>;
    /// Ends `session`, which locks its account, and clears the screen and the
    /// display's grid, so that nothing shown while the account was open, a
    /// recovery key among it, is left on the screen or in memory.
    fn end(&self, session: u64);
}

/// The one account unlocked at the console, with the session `users`
/// answered for it: its items are reached through that handle alone.
#[derive(Debug)]
pub struct Unlocked<U> {
    users: U,
    unlocked: Option<(String, u64)>,
}

impl<U: Users> Unlocked<U> {
    /// None unlocked yet.
    pub const fn new(users: U) -> Self {
        Self {
            users,
            unlocked: None,
        }
    }

    /// The session handle of account `name`, if it is the one unlocked.
    fn of(&self, name: &str) -> Option<u64> {
        self.unlocked
            .as_ref()
            .filter(|(unlocked, _)| unlocked == name)
            .map(|&(_, handle)| handle)
    }

    /// The session handle of the account a `/user/<name>/<item>` grant names,
    /// if it is the one unlocked.
    pub fn of_grant(&self, grant: Option<&str>) -> Option<u64> {
        let rest = grant?.strip_prefix("/user/")?;
        let (name, _) = rest.split_once('/')?;
        self.of(name)
    }

    /// Makes `handle` the session of account `name`, ending the previous one,
    /// which locks that account.
    fn start(&mut self, name: &str, handle: u64) {
        self.end();
        self.unlocked = Some((String::from(name), handle));
    }

    /// Ends the session, if any, and answers whether there was one for `name`.
    fn end_for(&mut self, name: &str) -> bool {
        let found = self.of(name).is_some();
        if found {
            self.end();
        }
        found
    }

    fn end(&mut self) {
        if let Some((_, handle)) = self.unlocked.take() {
            self.users.end(handle);
        }
    }

    /// Runs `request`, a line on a user, as `care` and the person say.
    pub fn user(
        &mut self,
        request: &Request<'_>,
        care: Care,
        reply: &mut [u8; MAX_MESSAGE],
        console: &mut impl Console,
    ) -> fmt::Result {
        let name = request.name;
        if request.action == Account::Remove && !removal_confirmed(name, care, console)? {
            return Ok(());
        }
        let channel = if is_item(request.action) {
            match self.of(name) {
                Some(session) => Some(session),
                None => return writeln!(console, "error: locked"),
            }
        } else {
            None
        };
        if !self.item_allowed(request, channel, reply, console)? {
            return Ok(());
        }
        let (mut old, mut new, mut again) =
            (Secret::unfilled(), Secret::unfilled(), Secret::unfilled());
        let old = match request.action {
            Account::Unlock => ask_secret(console, format_args!("password for {name}:"), &mut old)?,
            Account::RenewRecovery => ask_secret(
                console,
                format_args!("to replace the recovery key of {name}, their password:"),
                &mut old,
            )?,
            Account::Password => {
                ask_secret(console, format_args!("old password for {name}:"), &mut old)?
            }
            Account::Recover => {
                ask_secret(console, format_args!("recovery key for {name}:"), &mut old)?
            }
            Account::Create => ask_secret(
                console,
                format_args!("to create {name}, the disk password or recovery code:"),
                &mut old,
            )?,
            Account::Remove => ask_secret(
                console,
                format_args!(
                    "to remove {name}, their password, or the disk password or recovery code:"
                ),
                &mut old,
            )?,
            _ => "",
        };
        let new = match request.action {
            Account::Password | Account::Recover => {
                let asked = format_args!("new password for {name}:");
                match ask_new(console, asked, &mut new, &mut again)? {
                    Some(new) => new,
                    None => return writeln!(console, "error: passwords differ"),
                }
            }
            _ => "",
        };
        let Some(call) = call_for(request, old, new) else {
            return if self.end_for(name) {
                writeln!(console, "locked {name}")
            } else {
                writeln!(console, "error: locked")
            };
        };
        match self.answer_account(request, &call, channel, reply, console) {
            Ok(written) => written,
            Err(Fault::Failed(Failure::FirstUnlock)) => {
                self.first_unlock(name, old, reply, console)
            }
            Err(fault) => refused(fault, console),
        }
    }

    /// Whether a line on an item goes ahead on the account's session `channel`,
    /// as [`item_step`] and the person decide.
    fn item_allowed(
        &self,
        request: &Request<'_>,
        channel: Option<u64>,
        reply: &mut [u8; MAX_MESSAGE],
        console: &mut impl Console,
    ) -> Result<bool, fmt::Error> {
        if !replaces(request.action) {
            return Ok(true);
        }
        let get =
            accounts::Request::Get(accounts::GetRequest::default().with_item(Text(request.item)));
        let mut slot = 0;
        let found = self
            .users
            .call::<accounts::GetResponse<'_>>(channel, &get, reply, &mut slot)
            .map(|_| ());
        reply.zeroize();
        match item_step(request.action, found) {
            ItemStep::Ahead => Ok(true),
            ItemStep::Ask(question) => {
                writeln!(console, "/user/{}/{}", request.name, Escaped(request.item))?;
                confirmed(question, console)
            }
            ItemStep::Refuse(fault) => {
                refused(fault, console)?;
                Ok(false)
            }
        }
    }

    /// The first unlock of an account the owner created: `code` is the one-use
    /// code typed at the password prompt. The user sets their own password and
    /// alone sees the account's recovery key.
    fn first_unlock(
        &mut self,
        name: &str,
        code: &str,
        reply: &mut [u8; MAX_MESSAGE],
        console: &mut impl Console,
    ) -> fmt::Result {
        let (mut new, mut again) = (Secret::unfilled(), Secret::unfilled());
        let asked = format_args!("first unlock: your own password for {name}:");
        let Some(password) = ask_new(console, asked, &mut new, &mut again)? else {
            return writeln!(console, "error: passwords differ");
        };
        let call = accounts::Request::Claim(
            accounts::ClaimRequest::default()
                .with_name(Text(name))
                .with_code(Text(code))
                .with_password(Text(password)),
        );
        let mut slot = 0;
        match self
            .users
            .call::<accounts::ClaimResponse<'_>>(None, &call, reply, &mut slot)
        {
            Ok(claimed) => {
                self.start(name, claimed.session.raw());
                writeln!(
                    console,
                    "unlocked {name}\nrecovery key {}",
                    claimed.recovery.0
                )
            }
            Err(fault) => refused(fault, console),
        }
    }

    /// Sends `call` on `channel` and shows its answer. An unlock starts the
    /// account's session, and removing the unlocked account ends it.
    fn answer_account(
        &mut self,
        request: &Request<'_>,
        call: &accounts::Request<'_>,
        channel: Option<u64>,
        reply: &mut [u8; MAX_MESSAGE],
        console: &mut impl Console,
    ) -> Result<fmt::Result, Fault> {
        let (name, item) = (request.name, request.item);
        let mut slot = 0;
        let shown = match request.action {
            Account::Create => {
                let created = self
                    .users
                    .call::<accounts::CreateResponse<'_>>(channel, call, reply, &mut slot)?;
                writeln!(
                    console,
                    "created {name}: at their first unlock they type this code, then their own password\nfirst unlock code {}",
                    created.code.0
                )
            }
            Account::Unlock | Account::Recover => {
                let unlocked = self
                    .users
                    .call::<accounts::UnlockResponse>(channel, call, reply, &mut slot)?;
                self.start(name, unlocked.session.raw());
                if request.action == Account::Unlock {
                    writeln!(console, "unlocked {name}")
                } else {
                    writeln!(console, "recovered {name}")
                }
            }
            Account::Get => {
                let got = self
                    .users
                    .call::<accounts::GetResponse<'_>>(channel, call, reply, &mut slot)?;
                core::str::from_utf8(got.data.0)
                    .unwrap_or("<binary>")
                    .lines()
                    .try_for_each(|line| writeln!(console, "{line}"))
            }
            Account::RenewRecovery => {
                let renewed = self
                    .users
                    .call::<accounts::RenewRecoveryResponse<'_>>(channel, call, reply, &mut slot)?;
                writeln!(
                    console,
                    "new recovery key for {name}, the old one no longer works\nrecovery key {}",
                    renewed.recovery.0
                )
            }
            Account::Set | Account::Keep => {
                let set = self
                    .users
                    .call::<accounts::SetResponse>(channel, call, reply, &mut slot)?;
                writeln!(console, "stored {item} sealed={}", set.sealed)
            }
            action => {
                self.users
                    .call::<accounts::PasswordResponse>(channel, call, reply, &mut slot)?;
                match action {
                    Account::Remove => {
                        self.end_for(name);
                        writeln!(console, "removed {name}")
                    }
                    Account::Erase => writeln!(console, "erased {item}"),
                    _ => writeln!(console, "password changed for {name}"),
                }
            }
        };
        Ok(shown)
    }

    /// Asks `users` what the encrypted disk needs, and has the person set it up
    /// or open it, until it is open or cannot be.
    pub fn open_disk(&self, console: &mut impl Console) -> fmt::Result {
        let mut reply = [0; MAX_MESSAGE];
        let closed = loop {
            let mut slot = 0;
            let request = accounts::Request::Disk(accounts::DiskRequest::default());
            let state = self
                .users
                .call::<accounts::DiskResponse>(None, &request, &mut reply, &mut slot);
            match state.map(|answer| answer.state) {
                Ok(accounts::Disk::New) => self.set_up_disk(console)?,
                Ok(accounts::Disk::Locked) => self.start_disk(console)?,
                Err(fault) => break refused(fault, console),
                Ok(_) => return Ok(()),
            }
        };
        closed.and_then(|()| writeln!(console, "the disk stays closed"))
    }

    /// Sets up a new disk with its first user, whose password also opens the
    /// disk, with the TPM: one secret, the same on every machine.
    fn set_up_disk(&self, console: &mut impl Console) -> fmt::Result {
        writeln!(console, "new disk: type the first user's name")?;
        let mut name = [0; MAX_LINE];
        let name = console.ask(&mut name, true)?;
        if name.is_empty() {
            return writeln!(console, "error: type a name");
        }
        let (mut password, mut again) = (Secret::unfilled(), Secret::unfilled());
        let asked = format_args!("password for {name}, which also opens the disk:");
        let Some(password) = ask_new(console, asked, &mut password, &mut again)? else {
            return writeln!(console, "error: passwords differ");
        };
        let request = accounts::Request::Setup(
            accounts::SetupRequest::default()
                .with_name(Text(name))
                .with_password(Text(password)),
        );
        let mut buffer: Secret<[u8; MAX_MESSAGE]> = Secret::unfilled();
        let (reply, mut slot) = (buffer.expose_mut(), 0);
        match self
            .users
            .call::<accounts::SetupResponse<'_>>(None, &request, reply, &mut slot)
        {
            Ok(set) => {
                if set.account.0.is_empty() {
                    writeln!(console, "error: {name} not created")?;
                } else {
                    writeln!(console, "created {name}\nrecovery key {}", set.account.0)?;
                }
                writeln!(console, "disk recovery code: {}", set.recovery.0)
            }
            Err(fault) => refused(fault, console),
        }
    }

    /// Opens the locked disk with its password, a server's secret or the
    /// recovery code.
    fn start_disk(&self, console: &mut impl Console) -> fmt::Result {
        let asked = format_args!("disk locked: type its password or recovery code");
        let mut line = Secret::unfilled();
        let secret = ask_secret(console, asked, &mut line)?;
        let request =
            accounts::Request::Start(accounts::StartRequest::default().with_secret(Text(secret)));
        let mut buffer: Secret<[u8; MAX_MESSAGE]> = Secret::unfilled();
        let (reply, mut slot) = (buffer.expose_mut(), 0);
        match self
            .users
            .call::<accounts::StartResponse>(None, &request, reply, &mut slot)
        {
            Ok(_) => writeln!(console, "disk open"),
            Err(Fault::Failed(Failure::Reseal)) => self.reseal_disk(console),
            Err(fault) => refused(fault, console),
        }
    }

    /// Opens a disk whose TPM no longer releases its secret with the recovery
    /// code and seals it to this machine again, with a new disk password.
    fn reseal_disk(&self, console: &mut impl Console) -> fmt::Result {
        let mut code = Secret::unfilled();
        let code = ask_secret(
            console,
            format_args!(
                "tpm changed: type the disk recovery code; each user may then need their recovery key"
            ),
            &mut code,
        )?;
        let (mut password, mut again) = (Secret::unfilled(), Secret::unfilled());
        let asked = format_args!("new disk password:");
        let Some(password) = ask_new(console, asked, &mut password, &mut again)? else {
            return writeln!(console, "error: passwords differ");
        };
        if password.is_empty() {
            return writeln!(console, "error: type a password");
        }
        let request = accounts::Request::Reseal(
            accounts::ResealRequest::default()
                .with_code(Text(code))
                .with_password(Text(password)),
        );
        let mut buffer: Secret<[u8; MAX_MESSAGE]> = Secret::unfilled();
        let (reply, mut slot) = (buffer.expose_mut(), 0);
        match self
            .users
            .call::<accounts::ResealResponse<'_>>(None, &request, reply, &mut slot)
        {
            Ok(_) => writeln!(console, "disk open and sealed again"),
            Err(fault) => refused(fault, console),
        }
    }
}

/// Prints why `users` refused a request. A field past its maximum does not
/// encode, so `BadCall` from the channel means a value was too long.
fn refused(fault: Fault, console: &mut impl Console) -> fmt::Result {
    match fault {
        Fault::Failed(failure) => {
            writeln!(console, "error: {}", accounts::reason(failure))
        }
        Fault::Status(code) => writeln!(
            console,
            "error: the users service answered status {code:#x}"
        ),
        Fault::Channel(Error::BadCall) => writeln!(console, "error: too long"),
        Fault::Channel(_) => {
            writeln!(console, "error: the users service could not be reached")
        }
    }
}

#[cfg(test)]
mod tests;
