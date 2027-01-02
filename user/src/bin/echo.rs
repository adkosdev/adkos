//! Attack: pending LF-9, test programs leave the release image

#![no_std]
#![no_main]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::vec::Vec;

use adkos_user::ready::{self, Ready};
use adkos_user::tcp::{self, Connection, Listener};
use adkos_user::{Error, FOREVER, MAX_MESSAGE, udp, write};

adkos_user::entry!(main);

const CONSOLE: u64 = 0;
const NET: u64 = 1;
const PORT: u16 = 7;
const CONNECTIONS: u32 = 4;

/// A connection, and what it sent that was not sent back yet.
struct Echo {
    connection: Connection,
    data: Vec<u8>,
    has_ended: bool,
}

impl Echo {
    const fn new(connection: Connection) -> Self {
        Self {
            connection,
            data: Vec::new(),
            has_ended: false,
        }
    }

    /// Sends back what there is room for, and returns whether it did anything.
    fn serve(&mut self) -> Result<bool, tcp::Fault> {
        if self.data.is_empty() {
            let mut data = [0; tcp::MAX_DATA];
            let (len, ended) = self.connection.read(&mut data)?;
            self.data.extend(data.iter().take(len));
            self.has_ended = ended;
        }
        if self.data.is_empty() {
            return Ok(false);
        }
        let written = self.connection.write(&self.data)?;
        self.data.drain(..written);
        Ok(written > 0)
    }

    const fn is_done(&self) -> bool {
        self.has_ended && self.data.is_empty()
    }
}

/// Serves each connection of `open`, closes those that ended, and returns
/// whether any did anything.
fn serve(open: &mut Vec<Echo>) -> Result<bool, Error> {
    let mut is_busy = false;
    let mut lost = Ok(());
    open.retain_mut(|echo| match echo.serve() {
        Ok(served) => {
            is_busy |= served;
            !echo.is_done()
        }
        Err(tcp::Fault::Failed(_)) => false,
        Err(_) => {
            lost = Err(Error::PeerClosed);
            false
        }
    });
    lost.map(|()| is_busy)
}

/// Sends the next message that waits back to where it came from, and returns
/// whether there was one. It is lost when there is no way back.
fn echo_message(messages: &udp::Socket) -> Result<bool, Error> {
    let (mut buffer, mut slot) = ([0; MAX_MESSAGE], 0);
    let taken = messages.receive(&mut buffer, &mut slot);
    let Some(message) = taken.map_err(|_| Error::PeerClosed)? else {
        return Ok(false);
    };
    match messages.send(message.burst, message.data.0) {
        Ok(()) | Err(udp::Fault::Failed(_)) => Ok(true),
        Err(_) => Err(Error::PeerClosed),
    }
}

fn run() -> Result<(), Error> {
    let listener = Listener::open(NET, PORT, CONNECTIONS);
    let (listener, _) = listener.map_err(|_| Error::AccessDenied)?;
    let (messages, _) = udp::Socket::bind(NET, PORT).map_err(|_| Error::AccessDenied)?;
    write(CONSOLE, b"echo listening on tcp and udp port 7")?;
    let mut open = Vec::new();
    loop {
        let taken = listener.accept().map_err(|_| Error::PeerClosed)?;
        let mut is_busy = taken.is_some();
        open.extend(taken.map(Echo::new));
        is_busy |= echo_message(&messages)?;
        is_busy |= serve(&mut open)?;
        if !is_busy {
            let sockets: [&Ready; 2] = [listener.as_ref(), messages.as_ref()];
            let connections = open.iter().map(|echo| echo.connection.as_ref());
            let sockets: Vec<&Ready> = sockets.into_iter().chain(connections).collect();
            ready::wait(&sockets, FOREVER)?;
        }
    }
}

fn main(_: u64) -> u64 {
    match run() {
        Ok(()) => 0,
        Err(_) => 1,
    }
}
