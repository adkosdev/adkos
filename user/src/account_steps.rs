//! The steps of a line on a user at the shell and of opening the disk: what
//! each asks the person, what it asks of the users service then, and the one
//! account unlocked at the console.
//!
//! Attack: `mutants user/src/account_steps.rs`

use alloc::format;
use alloc::string::String;
use core::fmt;

use adkos_console::MAX_LINE;
use adkos_crypto::Secret;
use adkos_hid::Layout;
use adkos_shell::danger::{Care, Level};
use adkos_shell::home::{self, Action};
use adkos_shell::run::Grant;
use adkos_shell::steps::{Asks, allowed};
use adkos_shell::{Account, MAX_RECORDS, Request, units};
use adkos_wire::{Text, Wire};
use zeroize::Zeroize;

use crate::account::{self as accounts, Failure, Fault};
use crate::account_line::{call_for, item_call, item_level};
use crate::prompt::{Console, ask_new, ask_secret, confirmed, removal_confirmed};
use crate::{Error, MAX_MESSAGE};

/// What the shell asks for when the disk is locked.
const LOCKED: &str =
    "disk locked: type its password or recovery code, or forgot to set a new password";

/// What the shell asks for when the disk is out of step with the boot counter.
const OUT_OF_STEP: &str = "this disk is not as this machine left it: it is an older copy, it lost \
what was written, or the tpm was put back. Passwords changed and accounts removed since then are \
back as they were. To go on with it, type the disk recovery code";

/// What the shell says when the disk could not be opened, whatever was typed:
/// the files service may have crashed or the TPM failed.
const TYPE_THE_CODE: &str = "type it again, or the disk recovery code, which opens the disk \
without the tpm, or turn the machine off and on. Without the tpm nothing tells whether the disk is an \
older copy";

/// What the shell asks for when the disk takes no writes, or not its new seal.
const ONLY_READ: &str = "this disk takes no writes, or refused its new seal: it may be worn out or \
damaged, or a newer release changed it. What it has can be read, but nothing can be changed until \
it takes them again. Each user's own may be read too, with their recovery key if the disk was sealed \
again. Copy what you need. To read it, type the disk recovery code";

/// What the shell says of a disk that opened only to be read.
const OPEN_TO_READ: &str = "disk open, only to be read on this boot: it may be worn out or \
damaged, or a newer release changed it. Copy what you need";

/// What the person types in place of a disk password nobody knows.
const FORGOT: &str = "forgot";

/// What a new password for a disk whose own was forgotten costs.
const FORGOTTEN: &str = "a new disk password takes the disk recovery code. Each user then \
needs their own recovery key: the files of one without it are lost";

/// What the shell asks for when the TPM no longer opens the disk.
const TPM_CHANGED: &str = "tpm changed: type the disk recovery code; each user may then need \
their recovery key";

/// What the shell asks for under the recovery code of a new disk.
const WRITE_IT_DOWN: &str = "write it down: if the tpm fails, only this code opens the disk. \
To set up the disk, type the last nine characters of the code";

/// What the shell asks for under a new recovery code of a disk in use.
const REPLACES_THE_OLD: &str = "write it down: it replaces the old one once you type its last nine \
characters; an empty line keeps the old one";

/// What the shell says once the disk has its new recovery code.
const RECOVERY_CHANGED: &str = "disk recovery code changed: the old one no longer opens this disk, \
but it opens a copy made before; if someone else may have both, install again";

/// What the shell says when a disk may have what a change refused gave it.
const OLD_OR_NEW: &str =
    "if the disk was already being changed, the next boot takes the old one or the new one";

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

    /// The session handle of the account unlocked, if any, when `grant` is
    /// one of the user's files.
    pub fn of_grant(&self, grant: Option<Grant<'_>>) -> Option<u64> {
        matches!(grant, Some(Grant::Item(_)))
            .then(|| self.session())
            .flatten()
    }

    /// The session handle of the account unlocked, if any.
    fn session(&self) -> Option<u64> {
        self.unlocked.as_ref().map(|&(_, handle)| handle)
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
            Account::Lock => "",
        };
        if request.action == Account::Recover {
            let opened = self.recover_to_read(name, old, reply);
            if !matches!(opened, Err(Fault::Failed(Failure::WeakPassword))) {
                if console.drop_pending().is_err() {
                    writeln!(console, "error: the keys typed before could not be dropped")?;
                }
                return match opened {
                    Ok(()) => writeln!(console, "unlocked {name} to read, password unchanged"),
                    Err(fault) => refused(fault, console),
                };
            }
        }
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
        match self.answer_account(request, &call, reply, console) {
            Ok(written) => written,
            Err(Fault::Failed(Failure::FirstUnlock)) => {
                self.first_unlock(name, old, reply, console)
            }
            Err(fault) => refused(fault, console),
        }
    }

    /// The records of `ls user`, one per account. A page that promises more and
    /// goes no further is a fault, not the end of the list.
    pub fn accounts(&self) -> Result<String, Fault> {
        let mut records = String::new();
        let mut after = String::new();
        while records.lines().count() <= MAX_RECORDS {
            let list = accounts::ListRequest::default().with_after(Text(&after));
            let call = accounts::Request::List(list);
            let (mut reply, mut slot) = ([0; MAX_MESSAGE], 0);
            let page: accounts::ListResponse<'_> =
                self.users.call(None, &call, &mut reply, &mut slot)?;
            for account in page.accounts.as_slice() {
                let (name, state) = (account.name.0, word_of(account.state));
                records.extend(["name=", name, " state=", state, "\n"]);
            }
            if !page.more {
                break;
            }
            let end = page.accounts.as_slice().last();
            let end = end.map_or("", |account| account.name.0);
            if end <= after.as_str() {
                return Err(Fault::Channel(Error::Unknown));
            }
            after = String::from(end);
        }
        Ok(records)
    }

    /// Runs `request`, a line on a file of the user unlocked, as its `--dry`
    /// and `--force` and the person say.
    pub fn item(
        &self,
        request: &home::Request<'_>,
        reply: &mut [u8; MAX_MESSAGE],
        console: &mut impl Asks,
    ) -> fmt::Result {
        let Some(session) = self.session() else {
            return writeln!(console, "error: no user is unlocked; unlock user <name>");
        };
        let erases = request.action == Action::Remove;
        let level = if request.action == Action::Get {
            Ok(Level::Normal)
        } else {
            item_level(erases, self.look(session, request.item, reply))
        };
        let level = match level {
            Ok(level) => level,
            Err(fault) => return refused(fault, console),
        };
        let question = if erases { "remove it" } else { "replace it" };
        let path = format!("~/{}", request.item);
        if !allowed(request.care, level, (question, &path), console, |out| {
            writeln!(out, "{path}")
        })? {
            return Ok(());
        }
        self.answer_item(session, request, reply, console)
            .unwrap_or_else(|fault| refused(fault, console))
    }

    /// Whether `item` can be read on `session`. What it holds is wiped.
    fn look(&self, session: u64, item: &str, reply: &mut [u8; MAX_MESSAGE]) -> Result<(), Fault> {
        let get = accounts::Request::Get(accounts::GetRequest::default().with_item(Text(item)));
        let mut slot = 0;
        let found = self
            .users
            .call::<accounts::GetResponse<'_>>(Some(session), &get, reply, &mut slot)
            .map(|_| ());
        reply.zeroize();
        found
    }

    /// Sends the call `request` asks for on `session` and shows its answer.
    fn answer_item(
        &self,
        session: u64,
        request: &home::Request<'_>,
        reply: &mut [u8; MAX_MESSAGE],
        console: &mut impl fmt::Write,
    ) -> Result<fmt::Result, Fault> {
        let (call, item) = (item_call(request), request.item);
        let (session, mut slot) = (Some(session), 0);
        let users = &self.users;
        Ok(match request.action {
            Action::Get => {
                let got: accounts::GetResponse<'_> =
                    users.call(session, &call, reply, &mut slot)?;
                let text = core::str::from_utf8(got.data.0).unwrap_or("<binary>");
                adkos_shell::write_text(text, console)
            }
            Action::Set { .. } => {
                let set: accounts::SetResponse = users.call(session, &call, reply, &mut slot)?;
                writeln!(console, "stored {item} sealed={}", set.sealed)
            }
            Action::Remove => {
                users.call::<accounts::EraseResponse>(session, &call, reply, &mut slot)?;
                writeln!(console, "erased {item}")
            }
        })
    }

    /// Unlocks `name` with its recovery key `code` alone, which `users` does on
    /// a disk that is only read: any other needs a new password too, and answers
    /// so before it tries the key.
    fn recover_to_read(
        &mut self,
        name: &str,
        code: &str,
        reply: &mut [u8; MAX_MESSAGE],
    ) -> Result<(), Fault> {
        let recover = accounts::RecoverRequest::default().with_name(Text(name));
        let call = accounts::Request::Recover(recover.with_code(Text(code)));
        let mut slot = 0;
        let unlocked: accounts::RecoverResponse = self.users.call(None, &call, reply, &mut slot)?;
        self.start(name, unlocked.session.raw());
        Ok(())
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
        reply: &mut [u8; MAX_MESSAGE],
        console: &mut impl Console,
    ) -> Result<fmt::Result, Fault> {
        let name = request.name;
        let mut slot = 0;
        let shown = match request.action {
            Account::Create => {
                let created = self
                    .users
                    .call::<accounts::CreateResponse<'_>>(None, call, reply, &mut slot)?;
                writeln!(
                    console,
                    "created {name}: at their first unlock they type this code, then their own password\nfirst unlock code {}",
                    created.code.0
                )
            }
            Account::Unlock | Account::Recover => {
                let unlocked = self
                    .users
                    .call::<accounts::UnlockResponse>(None, call, reply, &mut slot)?;
                self.start(name, unlocked.session.raw());
                if request.action == Account::Unlock {
                    writeln!(console, "unlocked {name}")
                } else {
                    writeln!(console, "recovered {name}")
                }
            }
            Account::RenewRecovery => {
                let renewed = self
                    .users
                    .call::<accounts::RenewRecoveryResponse<'_>>(None, call, reply, &mut slot)?;
                writeln!(
                    console,
                    "new recovery key for {name}, the old one no longer works\nrecovery key {}",
                    renewed.recovery.0
                )
            }
            action => {
                self.users
                    .call::<accounts::PasswordResponse>(None, call, reply, &mut slot)?;
                if action == Account::Remove {
                    self.end_for(name);
                    writeln!(console, "removed {name}")
                } else {
                    writeln!(console, "password changed for {name}")
                }
            }
        };
        Ok(shown)
    }

    /// Asks `users` what the encrypted disk needs, and has the person set it up
    /// or open it, until it is open or cannot be. The keys are read first in
    /// the layout the disk records, and then as the person changes it.
    pub fn open_disk(&self, console: &mut impl Console) -> fmt::Result {
        let mut reply = [0; MAX_MESSAGE];
        let mut is_first = true;
        let closed = loop {
            let mut slot = 0;
            let request = accounts::Request::Disk(accounts::DiskRequest::default());
            let state = self
                .users
                .call::<accounts::DiskResponse>(None, &request, &mut reply, &mut slot);
            if let Ok(answer) = &state
                && core::mem::take(&mut is_first)
                && let Some(layout) = Layout::numbered(answer.keyboard)
            {
                console.set_layout(layout);
            }
            match state.map(|answer| answer.state) {
                Ok(accounts::Disk::New) => self.set_up_disk(console)?,
                Ok(accounts::Disk::Locked) => self.start_disk(LOCKED, true, console)?,
                Ok(accounts::Disk::OutOfStep) => self.start_disk(OUT_OF_STEP, false, console)?,
                Ok(accounts::Disk::OnlyRead) => self.start_disk(ONLY_READ, false, console)?,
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
                .with_password(Text(password))
                .with_keyboard(console.layout().number()),
        );
        let mut buffer: Secret<[u8; MAX_MESSAGE]> = Secret::unfilled();
        let (reply, mut slot) = (buffer.expose_mut(), 0);
        match self
            .users
            .call::<accounts::SetupResponse<'_>>(None, &request, reply, &mut slot)
        {
            Ok(set) => self.confirm_code(name, set.recovery.0, console),
            Err(fault) => refused(fault, console),
        }
    }

    /// Shows the disk's recovery `code` until the person types its end back,
    /// which sets up the disk with the first user `name`.
    fn confirm_code(&self, name: &str, code: &str, console: &mut impl Console) -> fmt::Result {
        loop {
            writeln!(console, "disk recovery code: {code}\n{WRITE_IT_DOWN}")?;
            let mut end = Secret::unfilled();
            let end = console.ask(end.expose_mut(), true)?;
            let request =
                accounts::Request::Confirm(accounts::ConfirmRequest::default().with_end(Text(end)));
            let mut buffer: Secret<[u8; MAX_MESSAGE]> = Secret::unfilled();
            let (reply, mut slot) = (buffer.expose_mut(), 0);
            let confirmed = self
                .users
                .call::<accounts::ConfirmResponse<'_>>(None, &request, reply, &mut slot);
            return match confirmed {
                Err(Fault::Failed(Failure::WrongCode) | Fault::Channel(Error::BadCall)) => {
                    refused(Fault::Failed(Failure::WrongCode), console)?;
                    continue;
                }
                Err(fault) => refused(fault, console),
                Ok(set) if set.account.0.is_empty() => {
                    writeln!(console, "error: {name} not created")
                }
                Ok(set) => writeln!(console, "created {name}\nrecovery key {}", set.account.0),
            };
        }
    }

    /// Opens the disk with what `asked` asks for: when it `is_locked` its
    /// password, a server's secret or the recovery code, or else the last alone.
    /// In place of a password nobody knows, the person sets a new one.
    fn start_disk(&self, asked: &str, is_locked: bool, console: &mut impl Console) -> fmt::Result {
        let mut line = Secret::unfilled();
        let secret = ask_secret(console, format_args!("{asked}"), &mut line)?;
        if is_locked && secret == FORGOT {
            writeln!(console, "{FORGOTTEN}")?;
            return if confirmed("set a new disk password", console)? {
                self.reseal_disk("type the disk recovery code:", console)
            } else {
                Ok(())
            };
        }
        let request = accounts::Request::Start(
            accounts::StartRequest::default()
                .with_secret(Text(secret))
                .with_keyboard(console.layout().number()),
        );
        let mut buffer: Secret<[u8; MAX_MESSAGE]> = Secret::unfilled();
        let (reply, mut slot) = (buffer.expose_mut(), 0);
        match self
            .users
            .call::<accounts::StartResponse>(None, &request, reply, &mut slot)
        {
            Ok(answer) if answer.only_read => writeln!(console, "{OPEN_TO_READ}"),
            Ok(_) => writeln!(console, "disk open"),
            Err(Fault::Failed(Failure::Reseal)) => self.reseal_disk(TPM_CHANGED, console),
            Err(fault @ Fault::Failed(Failure::Unavailable)) => {
                refused(fault, console)?;
                writeln!(console, "{TYPE_THE_CODE}")
            }
            Err(fault) => refused(fault, console),
        }
    }

    /// Opens a disk whose TPM no longer releases its secret, or whose password
    /// was forgotten, with the recovery code, which `asked` asks for, and seals
    /// it to this machine again, with a new disk password.
    fn reseal_disk(&self, asked: &str, console: &mut impl Console) -> fmt::Result {
        let mut code = Secret::unfilled();
        let code = ask_secret(console, format_args!("{asked}"), &mut code)?;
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
                .with_password(Text(password))
                .with_keyboard(console.layout().number()),
        );
        let mut buffer: Secret<[u8; MAX_MESSAGE]> = Secret::unfilled();
        let (reply, mut slot) = (buffer.expose_mut(), 0);
        match self
            .users
            .call::<accounts::ResealResponse<'_>>(None, &request, reply, &mut slot)
        {
            Ok(_) => writeln!(console, "disk open and sealed again"),
            Err(Fault::Failed(Failure::BadRequest)) => writeln!(
                console,
                "error: without a tpm, open the disk with its recovery code and type set disk password"
            ),
            Err(fault @ Fault::Failed(Failure::OnlyRead)) => {
                refused(fault, console)?;
                writeln!(console, "{OLD_OR_NEW}")
            }
            Err(fault @ Fault::Failed(Failure::Unavailable)) => {
                not_changed(fault, console)?;
                writeln!(console, "{TYPE_THE_CODE}")
            }
            Err(fault) => not_changed(fault, console),
        }
    }

    /// Changes the password of the open disk, which the one it has or its
    /// recovery code proves.
    pub fn disk_password(&self, console: &mut impl Console) -> fmt::Result {
        let mut proof = Secret::unfilled();
        let proof = ask_secret(
            console,
            format_args!("to change the disk password, the one it has or the disk recovery code:"),
            &mut proof,
        )?;
        let (mut password, mut again) = (Secret::unfilled(), Secret::unfilled());
        let asked = format_args!("new disk password:");
        let Some(password) = ask_new(console, asked, &mut password, &mut again)? else {
            return writeln!(console, "error: passwords differ");
        };
        if password == proof {
            return writeln!(console, "error: that is the password it has");
        }
        let request = accounts::Request::RenewDisk(
            accounts::RenewDiskRequest::default()
                .with_proof(Text(proof))
                .with_password(Text(password))
                .with_keyboard(console.layout().number()),
        );
        let mut buffer: Secret<[u8; MAX_MESSAGE]> = Secret::unfilled();
        let (reply, mut slot) = (buffer.expose_mut(), 0);
        match self
            .users
            .call::<accounts::RenewDiskResponse>(None, &request, reply, &mut slot)
        {
            Ok(_) => writeln!(
                console,
                "disk password changed: the old one no longer opens this disk; no user's password changed"
            ),
            Err(fault) => not_changed(fault, console),
        }
    }

    /// Has it be `nanoseconds` since 1970 when the clock of the kernel was `at` its
    /// own, for the owner of the machine, whom the disk's password or its recovery
    /// code proves.
    pub fn set_time(
        &self,
        (nanoseconds, at): (u64, u64),
        console: &mut impl Console,
    ) -> fmt::Result {
        let mut proof = Secret::unfilled();
        let proof = ask_secret(
            console,
            format_args!("to set the time, the disk password or the disk recovery code:"),
            &mut proof,
        )?;
        let request = accounts::Request::SetTime(
            accounts::SetTimeRequest::default()
                .with_proof(Text(proof))
                .with_nanoseconds(nanoseconds)
                .with_at(at),
        );
        let (mut reply, mut slot) = ([0; MAX_MESSAGE], 0);
        let set = self
            .users
            .call::<accounts::SetTimeResponse>(None, &request, &mut reply, &mut slot);
        if let Err(fault) = set {
            return refused(fault, console);
        }
        let now = units::dated(nanoseconds).unwrap_or_default();
        writeln!(
            console,
            "it was {now} in UTC when you typed it; the machine forgets it when it stops"
        )
    }

    /// Replaces the recovery code of the open disk with a new one, which is
    /// shown until the person types its end back or an empty line, which
    /// leaves the one before.
    pub fn disk_recovery(&self, console: &mut impl Console) -> fmt::Result {
        let mut proof = Secret::unfilled();
        let proof = ask_secret(
            console,
            format_args!("to change the disk recovery code, the disk password or the code it has:"),
            &mut proof,
        )?;
        let request = accounts::Request::NewDiskCode(
            accounts::NewDiskCodeRequest::default().with_proof(Text(proof)),
        );
        let mut buffer: Secret<[u8; MAX_MESSAGE]> = Secret::unfilled();
        let (reply, mut slot) = (buffer.expose_mut(), 0);
        let made = self
            .users
            .call::<accounts::NewDiskCodeResponse<'_>>(None, &request, reply, &mut slot);
        let code = match made {
            Ok(made) => made.recovery.0,
            Err(fault) => return refused(fault, console),
        };
        loop {
            writeln!(
                console,
                "new disk recovery code: {code}\n{REPLACES_THE_OLD}"
            )?;
            let mut end = Secret::unfilled();
            let end = console.ask(end.expose_mut(), true)?;
            if end.is_empty() {
                return match self.confirm_recovery(proof, end) {
                    Ok(()) => writeln!(console, "nothing changed"),
                    Err(fault) => refused(fault, console),
                };
            }
            match self.confirm_recovery(proof, end) {
                Ok(()) => return writeln!(console, "{RECOVERY_CHANGED}"),
                Err(Fault::Failed(Failure::WrongCode) | Fault::Channel(Error::BadCall)) => {
                    refused(Fault::Failed(Failure::WrongCode), console)?;
                }
                Err(fault) => return not_changed(fault, console),
            }
        }
    }

    /// Has the new recovery code replace the old one, once `end` is its end,
    /// or has `users` forget it when `end` is empty.
    fn confirm_recovery(&self, proof: &str, end: &str) -> Result<(), Fault> {
        let request = accounts::Request::ConfirmDiskCode(
            accounts::ConfirmDiskCodeRequest::default()
                .with_proof(Text(proof))
                .with_end(Text(end)),
        );
        let (mut reply, mut slot) = ([0; MAX_MESSAGE], 0);
        self.users
            .call::<accounts::ConfirmDiskCodeResponse>(None, &request, &mut reply, &mut slot)
            .map(drop)
    }
}

/// The word `ls user` shows for `state`.
const fn word_of(state: accounts::State) -> &'static str {
    match state {
        accounts::State::FirstUnlock => "first-unlock",
        accounts::State::Locked => "locked",
        accounts::State::Unlocked => "unlocked",
        accounts::State::Unread => "unread",
        _ => "broken",
    }
}

/// Says why the disk was not changed, or that it may have been.
fn not_changed(fault: Fault, console: &mut impl fmt::Write) -> fmt::Result {
    refused(fault, console)?;
    if may_be_done(fault) {
        writeln!(console, "{OLD_OR_NEW}")?;
    }
    Ok(())
}

/// Whether a disk may have the password or code that a change refused with
/// `fault` gave it: the refusal is not one made before the disk is written.
const fn may_be_done(fault: Fault) -> bool {
    !matches!(
        fault,
        Fault::Failed(
            Failure::WrongPassword
                | Failure::TooManyAttempts
                | Failure::WeakPassword
                | Failure::ShortWithoutTpm
                | Failure::OpenedByCode
                | Failure::OnlyRead
                | Failure::Reseal
                | Failure::TpmChanged
                | Failure::BootOptions
                | Failure::Tampered
        ) | Fault::Channel(Error::BadCall)
    )
}

/// Prints why `users` refused a request. A field past its maximum does not
/// encode, so `BadCall` from the channel means a value was too long.
pub fn refused(fault: Fault, console: &mut impl fmt::Write) -> fmt::Result {
    match fault {
        Fault::Failed(failure) => {
            writeln!(console, "error: {}", accounts::reason(failure))
        }
        Fault::Status(code) => writeln!(
            console,
            "error: the users service answered status {code:#x}"
        ),
        Fault::Channel(Error::BadCall) => writeln!(console, "error: too long"),
        Fault::Channel(Error::TimedOut) => writeln!(
            console,
            "error: the users service did not answer in time; it may still do what it was asked"
        ),
        Fault::Channel(_) => {
            writeln!(console, "error: the users service could not be reached")
        }
    }
}

#[cfg(test)]
mod tests;
