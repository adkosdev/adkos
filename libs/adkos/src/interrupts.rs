//! The interrupts of a device, as its driver waits for them.
//!
//! Attack: `mutants libs/adkos/src/interrupts.rs`

use alloc::vec::Vec;
use core::cell::Cell;

use adkos_abi::call;

use super::{Error, address_of, checked, clock, submit, wait_any, yield_now};

/// The lines of a device. The kernel gives an interrupt once and no other of
/// its line until its driver confirms it, which the next wait does: a driver
/// waits, serves its device and waits again. A line belongs to one
/// `Interrupts`, kept for as long as the line is waited for.
#[derive(Debug)]
pub struct Interrupts {
    lines: &'static [u64],
    /// The line whose interrupt the last wait gave, not confirmed yet.
    served: Cell<Option<u64>>,
}

impl Interrupts {
    #[must_use]
    pub const fn new(lines: &'static [u64]) -> Self {
        Self {
            lines,
            served: Cell::new(None),
        }
    }

    /// Those on `lines`, if each of them is an interrupt. A driver that waits
    /// on another handle by mistake is told at every turn that something
    /// came, and takes the processor from the rest without a sign.
    pub fn checked(lines: &'static [u64]) -> Result<Self, Error> {
        Self::checked_through(lines, |line| checked(call::CONFIRM, [line, 0, 0, 0]))
    }

    /// Like [`Self::checked`], with `confirm` to confirm a line, which fails
    /// with `NotFound` on one that gave no interrupt.
    fn checked_through(
        lines: &'static [u64],
        confirm: impl Fn(u64) -> Result<u64, Error>,
    ) -> Result<Self, Error> {
        for &line in lines {
            match confirm(line) {
                Ok(_) | Err(Error::NotFound) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(Self::new(lines))
    }

    /// Says that the device was served, and waits until `deadline` for
    /// another interrupt or for one of the `others`. Returns the position of
    /// what came, counting the lines first.
    pub fn wait(&self, others: &[u64], deadline: u64) -> Result<usize, Error> {
        self.wait_through(others, |confirmed, handles| match confirmed {
            Some(line) => confirm_and_wait(line, handles, deadline),
            None => wait_any(handles, deadline),
        })
    }

    /// Like [`Self::wait`], with `wait` to confirm the line it is given, if
    /// any, and to wait for one of the handles.
    fn wait_through(
        &self,
        others: &[u64],
        wait: impl FnOnce(Option<u64>, &[u64]) -> Result<usize, Error>,
    ) -> Result<usize, Error> {
        let confirmed = self.served.take();
        let came = if others.is_empty() {
            wait(confirmed, self.lines)?
        } else {
            let handles: Vec<u64> = self.lines.iter().chain(others).copied().collect();
            wait(confirmed, &handles)?
        };
        self.served.set(self.lines.get(came).copied());
        Ok(came)
    }
}

/// Confirms `line` and waits for one of `handles`, in one entry to the
/// kernel. A line with nothing to confirm changes nothing.
fn confirm_and_wait(line: u64, handles: &[u64], deadline: u64) -> Result<usize, Error> {
    let wait = [address_of(handles), handles.len() as u64, deadline, 0];
    let [_, came] = submit([(call::CONFIRM, [line, 0, 0, 0]), (call::WAIT, wait)]);
    usize::try_from(Error::decode(came)?).map_err(|_| Error::BadAddress)
}

/// Waits at most `milliseconds` for one of `interrupts`, or without any lets
/// others run. It may end early, which only makes a driver look at its device
/// sooner.
pub fn pause(interrupts: Option<&Interrupts>, milliseconds: u64) {
    match interrupts {
        Some(interrupts) => {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "a wait that ends early only makes the caller look at its device sooner"
            )]
            let _ = interrupts.wait(&[], clock().saturating_add(milliseconds));
        }
        None => yield_now(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A wait of `interrupts` that confirms `confirmed`, asks for `asked` and
    /// ends with `came`.
    fn wait(
        interrupts: &Interrupts,
        others: &[u64],
        (confirmed, asked): (Option<u64>, &[u64]),
        came: Result<usize, Error>,
    ) {
        let ended = interrupts.wait_through(others, |line, handles| {
            assert_eq!((line, handles), (confirmed, asked));
            came
        });
        assert_eq!(ended, came);
    }

    #[test]
    fn a_wait_confirms_the_line_the_one_before_gave_and_only_it() {
        let interrupts = Interrupts::new(&[4, 5]);
        wait(&interrupts, &[], (None, &[4, 5]), Ok(1));
        wait(&interrupts, &[], (Some(5), &[4, 5]), Ok(0));
        wait(&interrupts, &[8], (Some(4), &[4, 5, 8]), Ok(2));
        wait(&interrupts, &[8], (None, &[4, 5, 8]), Ok(0));
    }

    #[test]
    fn only_handles_of_interrupts_pass_the_check() {
        let check = |second| {
            Interrupts::checked_through(&[4, 5], |line| match line {
                4 => Err(Error::NotFound),
                _ => second,
            })
        };
        for idle in [Ok(0), Err(Error::NotFound)] {
            assert_eq!(
                check(idle).map(|interrupts| interrupts.lines),
                Ok(&[4, 5][..])
            );
        }
        for error in [Error::BadHandle, Error::WrongObject, Error::AccessDenied] {
            assert_eq!(
                check(Err(error)).map(|interrupts| interrupts.lines),
                Err(error)
            );
        }
    }

    #[test]
    fn a_wait_that_gives_nothing_leaves_nothing_to_confirm() {
        let interrupts = Interrupts::new(&[4]);
        wait(&interrupts, &[], (None, &[4]), Ok(0));
        wait(&interrupts, &[], (Some(4), &[4]), Err(Error::TimedOut));
        wait(&interrupts, &[], (None, &[4]), Ok(0));
        let none = Interrupts::new(&[]);
        wait(&none, &[], (None, &[]), Err(Error::TimedOut));
        wait(&none, &[8], (None, &[8]), Ok(0));
        wait(&none, &[8], (None, &[8]), Ok(0));
    }
}
