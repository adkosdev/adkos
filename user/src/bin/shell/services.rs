//! The services the shell asks, on its channels to them.
//!
//! Attack: `fuzz protocol_bytes`

#![forbid(unsafe_code)]

use alloc::string::String;
use alloc::vec::Vec;

use adkos_protocols::install;
use adkos_shell::steps::{Entry, Files, Kind};
use adkos_wire as wire;

use adkos_user::account_steps::Users;
use adkos_user::install_steps::Installer;
use adkos_user::net_steps::Network;
use adkos_user::shell_loop;
use adkos_user::{
    Error, MAX_MESSAGE, account, channel, clock, files, protocol, query, release, screen, socket,
};

use adkos_protocols::directory::Failure;
use adkos_user::files::{Fault, How, Refusal, Rights};

use super::{FILES, NAMESPACE, NET, SCREEN, USERS};

const _: () = assert!(adkos_shell::files::MAX_PATH == files::MAX_PATH);
const _: () = assert!(adkos_shell::users::MAX_NAME == adkos_protocols::account::MAX_NAME);

/// The files service, on the shell's channel to it: the directory that is
/// the root of the shell's paths.
pub struct Storage;

/// `path` from the root, as the files service takes it.
fn below(path: &str) -> &str {
    path.trim_start_matches('/')
}

impl Files for Storage {
    type Fault = Fault;

    /// The order of the names is that of their bytes.
    fn each(&self, most: u32, path: &str, each: &mut dyn FnMut(Entry<'_>)) -> Result<(), Fault> {
        let about = files::about(FILES, below(path))?;
        if about.kind != files::Kind::Directory {
            let name = path.rsplit('/').next().unwrap_or_default();
            each(shell_loop::entry(name, &about));
            return Ok(());
        }
        let directory = files::enter(FILES, below(path), Rights::READ)?;
        let mut found = Vec::new();
        directory.each(usize::try_from(most).unwrap_or(usize::MAX), |entry| {
            found.push((String::from(entry.name.0), entry.about));
        })?;
        found.sort_unstable_by(|(one, _), (other, _)| one.cmp(other));
        for (name, about) in &found {
            each(shell_loop::entry(name, about));
        }
        Ok(())
    }

    fn about(&self, path: &str) -> Result<Option<(Kind, u64)>, Fault> {
        match files::about(FILES, below(path)) {
            Ok(about) => {
                let entry = shell_loop::entry("", &about);
                Ok(Some((entry.kind, entry.size)))
            }
            Err(Fault::Failed(Refusal::Directory(Failure::NotFound))) => Ok(None),
            Err(fault) => Err(fault),
        }
    }

    fn read(&self, path: &str) -> Result<Vec<u8>, Fault> {
        read(path, b"")
    }

    fn make(&self, path: &str) -> Result<(), Fault> {
        files::make(FILES, below(path))
    }

    fn create(&self, path: &str, data: &[u8]) -> Result<(), Fault> {
        files::put(FILES, below(path), data, true)
    }

    fn replace(&self, path: &str, data: &[u8]) -> Result<(), Fault> {
        files::put(FILES, below(path), data, false)
    }

    fn append(&self, path: &str, data: &[u8]) -> Result<(), Fault> {
        let file = files::open(FILES, below(path), How::default(), Rights::WRITE)?;
        file.write_all(None, data)?;
        file.sync()
    }

    fn remove(&self, path: &str) -> Result<(), Fault> {
        match files::remove(FILES, below(path), files::Kind::File) {
            Err(Fault::Failed(Refusal::Directory(Failure::IsDirectory))) => {
                files::remove(FILES, below(path), files::Kind::Directory)
            }
            removed => removed,
        }
    }

    fn rename(&self, path: &str, to: &str) -> Result<(), Fault> {
        files::move_to(FILES, below(path), below(to), true)
    }
}

/// The whole of a file, `suffix` added to its name.
pub fn read(path: &str, suffix: &[u8]) -> Result<Vec<u8>, Fault> {
    let name = [path.as_bytes(), suffix].concat();
    let name = core::str::from_utf8(&name).map_err(|_| Fault::Channel(Error::BadAddress))?;
    let file = files::open(FILES, below(name), How::default(), Rights::READ)?;
    shell_loop::read(
        || Ok(file.about()?.version),
        |offset, into| file.read(offset, into),
    )
}

/// The install service, which takes the place of files in install mode.
pub struct Installs;

impl Installer for Installs {
    fn machine<'r>(&self, reply: &'r mut [u8; MAX_MESSAGE]) -> Result<&'r str, Error> {
        query(NAMESPACE, "/sys/machine", reply)
            .map(|records| core::str::from_utf8(records).unwrap_or_default())
    }

    fn call<'b, T: wire::Wire<'b>>(
        &self,
        request: &install::Request<'_>,
        reply: &'b mut [u8; MAX_MESSAGE],
        slot: &'b mut u64,
    ) -> Result<T, protocol::Fault<install::Failure>> {
        protocol::ask(
            FILES,
            protocol::patience::INSTALL,
            |call, bytes, handles| request.encode(call, install::SINCE, bytes, handles),
            (reply, slot),
            install::SINCE,
            install::Failure::from_value,
        )
    }
}

/// The network service, on the shell's channel to it.
pub struct Net;

impl Network for Net {
    fn call<'b, T: wire::Wire<'b>>(
        &self,
        request: &socket::Request<'_>,
        reply: &'b mut [u8; MAX_MESSAGE],
        slot: &'b mut u64,
    ) -> Result<T, socket::Fault> {
        socket::call(NET, request, reply, slot)
    }

    fn clock(&self) -> u64 {
        clock()
    }

    fn channel(&self) -> Option<(u64, u64)> {
        channel().ok()
    }

    fn release(&self, handle: u64) {
        release(handle);
    }
}

/// The channel to the users service.
pub struct Accounts;

impl Users for Accounts {
    fn call<'b, T: wire::Wire<'b>>(
        &self,
        session: Option<u64>,
        request: &account::Request<'_>,
        reply: &'b mut [u8; MAX_MESSAGE],
        slot: &'b mut u64,
    ) -> Result<T, account::Fault> {
        account::call(session.unwrap_or(USERS), request, reply, slot)
    }

    fn end(&self, session: u64) {
        release(session);
        #[expect(
            clippy::let_underscore_must_use,
            reason = "a display that takes no text cannot be cleared, and the session is closed already"
        )]
        let _ = screen::text(SCREEN, b"\x1b[2J\x1b[H");
    }
}
