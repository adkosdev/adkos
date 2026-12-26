//! The services the shell asks, on its channels to them.
//!
//! Attack: `fuzz protocol_bytes`

#![forbid(unsafe_code)]

use alloc::vec::Vec;

use adkos_protocols::install;
use adkos_shell::files;
use adkos_shell::steps::{Entry, Files};
use adkos_wire as wire;

use adkos_user::account_steps::Users;
use adkos_user::install_steps::Installer;
use adkos_user::net_steps::Network;
use adkos_user::shell_loop::{self, entry};
use adkos_user::{
    Error, MAX_MESSAGE, account, channel, clock, file, protocol, query, release, screen, socket,
};

use super::{FILES, NAMESPACE, NET, SCREEN, USERS};

const _: () = assert!(files::MAX_PATH == file::MAX_PATH);
const _: () = assert!(adkos_shell::users::MAX_NAME == adkos_protocols::account::MAX_NAME);

/// The files service, on the shell's channel to it.
pub struct Storage;

impl Files for Storage {
    type Fault = file::Fault;

    fn each(
        &self,
        most: u32,
        path: &str,
        each: &mut dyn FnMut(Entry<'_>),
    ) -> Result<(), file::Fault> {
        file::each(FILES, most, path, |found| each(entry(found)))
    }

    fn read(&self, path: &str) -> Result<Vec<u8>, file::Fault> {
        read(path, b"")
    }

    fn make(&self, path: &str, directory: bool) -> Result<(), file::Fault> {
        file::new(FILES, path, directory)
    }

    fn set(&self, path: &str, data: &[u8]) -> Result<(), file::Fault> {
        file::set(FILES, path, data)
    }

    fn write(&self, path: &str, offset: u64, data: &[u8]) -> Result<(), file::Fault> {
        file::write_all(FILES, path, offset, data)
    }

    fn create(&self, path: &str, data: &[u8]) -> Result<(), file::Fault> {
        file::create(FILES, path, data)
    }

    fn replace(&self, path: &str, beside: &str, data: &[u8]) -> Result<(), file::Fault> {
        file::replace(FILES, path, beside, data)
    }

    fn remove(&self, path: &str) -> Result<(), file::Fault> {
        file::remove(FILES, path)
    }

    fn rename(&self, path: &str, to: &str) -> Result<(), file::Fault> {
        file::rename(FILES, path, to)
    }
}

/// The whole of a file, `suffix` added to its name.
pub fn read(path: &str, suffix: &[u8]) -> Result<Vec<u8>, file::Fault> {
    shell_loop::read(path, suffix, |name, offset, into| {
        file::get(FILES, name, offset, into)
    })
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
