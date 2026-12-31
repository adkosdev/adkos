//! Attack: none, joins the libraries to what the kernel granted, with no logic

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

mod programs;
mod services;

use alloc::vec::Vec;

use adkos_user::run_steps::Programs;
use adkos_user::shell_loop::{self, Machine};
use adkos_user::terminal::{Device, Terminal};
use adkos_user::time::{self, Dates, NotSet};
use adkos_user::{
    Child, Error, MAX_MESSAGE, Options, duplicate, files, input, keys, load, query, release,
    rights, screen, spawn, wait, write,
};

use programs::Started;
use services::{Accounts, Installs, Net, Storage};

adkos_user::entry!(main);

const INPUT: u64 = 0;
const CONSOLE: u64 = 1;
const NAMESPACE: u64 = 2;
const LAUNCHER: u64 = 3;
const FILES: u64 = 4;
const NET: u64 = 5;
const USERS: u64 = 6;
const TIME: u64 = 7;
const SELFTEST: u64 = 8;
const SCREEN: u64 = 9;

/// What the kernel granted.
struct Granted;

impl Device for Granted {
    fn key(&self) -> Result<keys::Typed, Error> {
        keys::typed(input::receive(INPUT)?).ok_or(Error::WrongObject)
    }

    fn drop_keys(&self) -> Result<(), Error> {
        input::drop_pending(INPUT)
    }

    fn log(&self, line: &[u8]) -> Result<(), Error> {
        write(CONSOLE, line).map(drop)
    }

    fn show(&self, text: &[u8]) -> Result<(), Error> {
        screen::text(SCREEN, text)
    }
}

impl Programs for Granted {
    fn output(&self) -> Option<u64> {
        duplicate(CONSOLE, rights::ALL).ok()
    }

    fn release(&self, handle: u64) {
        release(handle);
    }

    fn read(&self, path: &str, suffix: &[u8]) -> Result<Vec<u8>, files::Fault> {
        services::read(path, suffix)
    }

    fn open(&self, path: &str) -> Result<u64, files::Fault> {
        services::open(path).map(files::File::into_raw)
    }

    fn spawn(&self, name: &str, options: &Options<'_>) -> Result<Child, Error> {
        spawn(LAUNCHER, name, options)
    }

    fn load(&self, image: &[u8], options: &Options<'_>) -> Result<Child, Error> {
        load(LAUNCHER, image, options)
    }
}

impl Machine for Granted {
    type Files = Storage;
    type Installer = Installs;
    type Network = Net;
    type Program = Started;

    fn files(&self) -> Storage {
        Storage
    }

    fn installer(&self) -> Installs {
        Installs
    }

    fn network(&self) -> Net {
        Net
    }

    fn program(&self, child: Child) -> Started {
        Started(child)
    }

    fn wait_for_checks(&self) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "checks that ended without a word are over too"
        )]
        let _ = wait(SELFTEST, &mut [0; 8]);
    }

    fn now(&self) -> Option<u64> {
        time::read(TIME).ok().map(|reading| Dates(reading).now())
    }

    fn set_time(&self, nanoseconds: u64) -> Result<(), NotSet> {
        time::set(TIME, nanoseconds)
    }

    fn query<'r>(&self, path: &str, reply: &'r mut [u8; MAX_MESSAGE]) -> Result<&'r [u8], Error> {
        query(NAMESPACE, path, reply)
    }
}

/// Its argument is the boot's mode.
fn main(mode: u64) -> u64 {
    shell_loop::serve(mode, &mut Terminal::new(Granted), Accounts) as u64
}
