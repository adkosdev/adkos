//! The services the shell asks, on its channels to them.
//!
//! Attack: `fuzz protocol_bytes`

#![forbid(unsafe_code)]

use alloc::string::String;
use alloc::vec::Vec;

use adkos_bytes::le;
use adkos_protocols::install;
use adkos_serve::internet::NO_NETWORK;
use adkos_shell::steps::{Entry, Files, Kind, LARGEST};
use adkos_wire as wire;

use adkos_user::account_steps::Users;
use adkos_user::install_steps::Installer;
use adkos_user::net_steps::{self, Network};
use adkos_user::shell_loop;
use adkos_user::tcp::{self, Connection};
use adkos_user::{
    Error, MAX_MESSAGE, account, clock, files, internet, protocol, query, release, screen, socket,
};

use adkos_protocols::directory::Failure;
use adkos_user::files::{Fault, File, How, Refusal, Rights};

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
        let most = usize::try_from(most).unwrap_or(usize::MAX);
        let gather = |found: &mut Vec<_>| {
            directory.each(most, |entry| {
                found.push((String::from(entry.name.0), entry.about));
            })
        };
        shell_loop::sorted(gather, each)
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
        files::remove_any(FILES, below(path))
    }

    fn rename(&self, path: &str, to: &str, replaces: bool) -> Result<(), Fault> {
        files::move_to(FILES, below(path), below(to), replaces)
    }
}

/// The whole of a file, `suffix` added to its name.
pub fn read(path: &str, suffix: &[u8]) -> Result<Vec<u8>, Fault> {
    let name = [path.as_bytes(), suffix].concat();
    let name = core::str::from_utf8(&name).map_err(|_| Fault::Channel(Error::BadAddress))?;
    files::open(FILES, below(name), How::default(), Rights::READ)?.whole(LARGEST)
}

/// The file at `path`, to read and write it.
pub fn open(path: &str) -> Result<File, Fault> {
    let rights = Rights::READ.union(Rights::WRITE);
    files::open(FILES, below(path), How::default(), rights)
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

/// How long a `ping` waits for the peer, in milliseconds: longer than what
/// `net` waits for a network before it says that there is none.
const PING_PATIENCE: u64 = NO_NETWORK + 2000;

/// The network service, on the shell's channel to it.
pub struct Net;

impl Network for Net {
    fn resolve(&self, name: &str) -> Result<[u8; 4], net_steps::Fault> {
        let found = internet::resolve(NET, name);
        found
            .map(|(address, _)| address)
            .map_err(net_steps::Fault::Internet)
    }

    fn reach(&self, address: [u8; 4], port: u16) -> Result<(), net_steps::Fault> {
        let started = Connection::start(NET, address, port);
        let connection = started.map_err(net_steps::Fault::Internet)?;
        let until = clock().saturating_add(PING_PATIENCE);
        let is_open = || connection.is_open().map_err(net_steps::Fault::Connection);
        while !is_open()? {
            let waited = connection.wait(until);
            waited.map_err(|error| {
                net_steps::Fault::Connection(match error {
                    Error::TimedOut => tcp::Fault::Failed(tcp::Failure::TimedOut),
                    error => tcp::Fault::Channel(error),
                })
            })?;
        }
        Ok(())
    }

    fn set_server(&self, address: [u8; 4], port: u16) -> Result<(), net_steps::Fault> {
        let request = socket::Request::Server(
            socket::ServerRequest::default()
                .with_address(le::u32(address))
                .with_port(port),
        );
        let (mut buffer, mut slot) = ([0; MAX_MESSAGE], 0);
        let set = socket::call(NET, &request, &mut buffer, &mut slot);
        set.map(|socket::ServerResponse { .. }| ())
            .map_err(net_steps::Fault::Server)
    }

    fn lend(&self, share: internet::Share) -> Option<u64> {
        internet::lend(NET, share).ok()
    }

    fn clock(&self) -> u64 {
        clock()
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
