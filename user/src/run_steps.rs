//! The steps of a program the shell runs: started from the boot archive or
//! from a signed file, followed until it ends or Ctrl+C stops it, and how it
//! ended.
//!
//! Attack: `mutants user/src/run_steps.rs`

use alloc::vec::Vec;
use core::fmt::{self, Write};

use adkos_console::{Ahead, STOP};
use adkos_crypto::Secret;
use adkos_shell::run::{self, Launch};
use zeroize::Zeroize;

use crate::lending::{Lender, Lent};
use crate::{Cause, Child, Ended, Error, MAX_MESSAGE, Options, Quota, Text, files, unstarted};

/// The bytes of one page of memory.
const PAGE: u64 = 4096;

/// Where programs come from, and what they are given.
pub trait Programs {
    /// A handle of its own to the shell's output, for the program.
    fn output(&self) -> Option<u64>;
    fn release(&self, handle: u64);
    /// The whole file at `path` with `suffix` after it.
    fn read(&self, path: &str, suffix: &[u8]) -> Result<Vec<u8>, files::Fault>;
    /// Starts the program `name` of the boot archive.
    fn spawn(&self, name: &str, options: &Options<'_>) -> Result<Child, Error>;
    /// Starts `image`, a program followed by its signature.
    fn load(&self, image: &[u8], options: &Options<'_>) -> Result<Child, Error>;
}

/// Starts the program a line asks for, or says why not.
pub fn start(programs: &impl Programs, launch: &Launch<'_>) -> Result<Child, &'static str> {
    let output = programs
        .output()
        .ok_or("no handle is left to lend the program its output")?;
    let mut argument = Text::<20>::new();
    argument.add(format_args!("{}", launch.argument));
    let options = Options {
        arguments: core::str::from_utf8(argument.as_bytes()).unwrap_or_default(),
        handles: &[output],
        quota: Quota {
            pages: launch.memory.div_ceil(PAGE),
            ..Quota::default()
        },
    };
    let started = launched(programs, &launch.program, &options);
    if started.is_err() {
        programs.release(output);
    }
    started
}

/// Starts `program`: one of the boot archive, or a signed one read from the
/// files service.
fn launched(
    programs: &impl Programs,
    program: &run::Program<'_>,
    options: &Options<'_>,
) -> Result<Child, &'static str> {
    let place = match program {
        run::Program::Named(name) => return programs.spawn(name, options).map_err(unstarted),
        run::Program::File(place) => place,
    };
    let path = place.as_str();
    let image = programs
        .read(path, b"")
        .and_then(|mut image| {
            image.extend(programs.read(path, b".sig")?);
            Ok(image)
        })
        .map_err(|fault| match fault {
            files::Fault::Failed(failure) => files::explain(failure),
            _ => "the files service did not hand over the program",
        })?;
    programs.load(&image, options).map_err(unstarted)
}

/// What the shell waits for while a program runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Next {
    /// The program ended.
    End,
    /// A key, or `None` once there are no more.
    Key(Option<u8>),
    /// A request on the program's channel.
    Request,
}

impl Next {
    /// The handles to wait on for what comes next, the first of them that is
    /// ready first: the end of `child` comes before a key of `input`, and a
    /// key before a request, so a program that never stops asking can be
    /// stopped.
    #[must_use]
    pub const fn awaited(child: &Child, input: u64) -> [u64; 3] {
        [child.process, input, child.channel]
    }

    /// What came when the handle at `ready` among [`Self::awaited`] is.
    pub fn of(ready: usize, key: impl FnOnce() -> Option<u8>) -> Self {
        match ready {
            0 => Self::End,
            1 => Self::Key(key()),
            _ => Self::Request,
        }
    }
}

/// A program that runs in the foreground.
pub trait Running {
    /// Waits for what comes next, as [`Next::awaited`] orders it.
    fn next(&mut self) -> Result<Next, Error>;
    /// Answers the request that waits on the program's channel.
    fn serve(&mut self, reply: &mut [u8; MAX_MESSAGE]);
    /// Kills the program, and says whether it still ran.
    fn kill(&mut self) -> bool;
    /// How the program ended.
    fn ended<'r>(&mut self, reply: &'r mut [u8; MAX_MESSAGE]) -> Result<Ended<'r>, Error>;
}

/// A program the shell started, and the services it reaches for it.
pub trait Program: Lender {
    /// Waits for what comes next, as [`Next::awaited`] orders it.
    fn next(&self) -> Result<Next, Error>;
    /// The length of the next message on the program's channel, written over
    /// `message`, and the handle that came with it.
    fn receive(&self, message: &mut [u8; MAX_MESSAGE]) -> Result<(usize, Option<u64>), Error>;
    /// Waits a moment.
    fn pause(&self);
    fn kill(&self) -> Result<u64, Error>;
    /// How the program ended.
    fn ended<'r>(&self, reply: &'r mut [u8; MAX_MESSAGE]) -> Result<Ended<'r>, Error>;
    /// Closes the handles to the program.
    fn close(&self);
}

impl<P: Program> Running for Lent<'_, P> {
    fn next(&mut self) -> Result<Next, Error> {
        self.lender().next()
    }

    /// Answers it within what the program was lent. A channel that gives no
    /// message, such as that of a program about to end, is left a moment.
    fn serve(&mut self, reply: &mut [u8; MAX_MESSAGE]) {
        let Ok((len, moved)) = self.lender().receive(reply) else {
            self.lender().pause();
            return;
        };
        let message = Secret::new(Vec::from(reply.get(..len).unwrap_or_default()));
        reply.zeroize();
        Lent::serve(self, message.expose(), moved);
    }

    fn kill(&mut self) -> bool {
        self.lender().kill().is_ok()
    }

    fn ended<'r>(&mut self, reply: &'r mut [u8; MAX_MESSAGE]) -> Result<Ended<'r>, Error> {
        self.lender().ended(reply)
    }
}

/// How a program the shell followed ended, and whether Ctrl+C did it.
#[derive(Debug, PartialEq)]
pub struct Followed<'r> {
    ended: Result<Ended<'r>, Error>,
    stopped: bool,
}

/// Serves a program until it ends, or until Ctrl+C kills it. The other keys
/// typed meanwhile are kept in `ahead`. Without the keys nothing else could
/// stop the program, so losing them kills it too.
pub fn follow<'r>(
    program: &mut impl Running,
    ahead: &mut Ahead,
    reply: &'r mut [u8; MAX_MESSAGE],
) -> Followed<'r> {
    let mut stopped = false;
    let ended = loop {
        match program.next() {
            Ok(Next::End) => break program.ended(reply),
            Ok(Next::Key(key)) => {
                let stops = ahead.stops(key.unwrap_or(STOP));
                stopped = (stops && program.kill()) || stopped;
            }
            Ok(Next::Request) => program.serve(reply),
            Err(error) => break Err(error),
        }
    };
    Followed { ended, stopped }
}

impl Followed<'_> {
    /// Says how the program ended.
    pub fn say(&self, console: &mut impl Write) -> fmt::Result {
        match self.ended {
            Ok(Ended::Exited(code)) => writeln!(console, "exited code={code}"),
            Ok(Ended::Killed(fault)) if self.stopped && fault.cause == Cause::Stopped => {
                writeln!(console, "stopped")
            }
            Ok(Ended::Killed(fault)) => writeln!(console, "killed {}", fault.name.0),
            Err(error) => writeln!(
                console,
                "error: the program could not be followed: {error:?}"
            ),
        }
    }
}

#[cfg(test)]
mod tests;
