//! Start-up failures of device drivers, named by the step that failed, so a
//! boot log says why a device was left unused and not only that it was, and
//! the test-mode proof that the IOMMU blocks a driver's stray DMA.
//!
//! Attack: none, a driver's start-up handshake with the kernel

use core::fmt;

use crate::{ARCH, Error, Interrupts, Text, clock, cycles, log, measure, sleep};

/// What `selftest` sends on the reports channel to have `xhci` crash, so
/// that the report shows the kernel starting it again, and to `fault` for
/// the same. The driver serves
/// that channel only in test mode, and no request of the block protocol is
/// this short.
pub const CRASH: &[u8] = b"crash";
/// What `selftest` sends on the reports channel to have `xhci` forge an
/// interrupt with its stick, so that the IOMMU is seen to block it.
pub const FORGE: &[u8] = b"forge";
/// Set in a driver's argument, above its interrupt count, in test mode.
pub const TEST_MODE: u64 = 1 << 8;

/// A bus address no driver's IOMMU domain maps: the kernel never hands out
/// the first MiB, so no DMA buffer lies there.
pub const STRAY: u64 = 0x8_0000;
/// Where the kernel reports an interrupt request the IOMMU blocked
/// ([`crate::blocked_dma`]).
const INTERRUPTS: u64 = 0xfee0_0000;
/// Where a device writes 4 bytes to forge an x86 interrupt: a request for
/// entry `ff00h` of the interrupt remapping table, far past those the kernel
/// has. An AMD IOMMU takes the entry from the bytes written instead, and
/// the first 4 of a USB device descriptor name entry `112h`, past the
/// kernel's too; a stick that lies there reaches at most the interrupts its
/// own controller already has.
pub const FORGED_INTERRUPT: u64 = 0xfeef_e014;
/// How long a device has to reach [`STRAY`] and the IOMMU to log it, in
/// milliseconds.
const STRAY_WAIT: u64 = 200;
/// The most blocked DMA of a device from before the proof that it reads
/// away before each attempt.
const STALE_FAULTS: usize = 16;
/// How many times the proof sends the device to [`STRAY`] before it says
/// `no`: a unit whose few fault records another device's faults fill drops
/// this device's, so one attempt alone can miss it.
const STRAY_ATTEMPTS: usize = 3;
/// How many pages of DMA memory a driver takes to time one: each at a random
/// address, so with up to three page tables of its own, which the smallest
/// share of table memory still holds.
const TIMED_TAKES: usize = measure::REPETITIONS;

/// The step of a driver's start-up that failed, and the error it returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Failure {
    pub step: &'static str,
    pub error: Error,
}

impl fmt::Display for Failure {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "failed at {}: {:?}", self.step, self.error)
    }
}

/// Names the start-up step a fallible call belongs to.
pub trait Step<T> {
    fn step(self, name: &'static str) -> Result<T, Failure>;
}

impl<T> Step<T> for Result<T, Error> {
    fn step(self, name: &'static str) -> Result<T, Failure> {
        self.map_err(|error| Failure { step: name, error })
    }
}

/// Writes `<driver> failed at <step>: <error>` to `console`.
pub fn report(console: u64, driver: &str, failure: Failure) {
    let mut line = Text::<96>::new();
    if fmt::Write::write_fmt(&mut line, format_args!("{driver} {failure}")).is_ok() {
        log(console, line.as_bytes());
    }
}

/// The interrupts of a device on `lines`, if its driver has them and each is one.
pub fn interrupts(wanted: bool, lines: &'static [u64]) -> Result<Option<Interrupts>, Error> {
    wanted.then(|| Interrupts::checked(lines)).transpose()
}

/// A device that test mode sends to make DMA at [`STRAY`], to see the
/// IOMMU block it.
pub trait StrayDma {
    /// Stops the device and readies it for [`Self::stray`].
    fn reset(&mut self) -> Result<(), Error>;
    /// Makes the device read from or write to [`STRAY`].
    fn stray(&mut self);
    /// Stops the device for good.
    fn stop(&mut self);
    /// The address of the device's next DMA its IOMMU blocked, if any, and
    /// [`Error::NotFound`] when no IOMMU serves it.
    fn blocked(&mut self) -> Result<Option<u64>, Error>;
    /// The clock, in milliseconds.
    fn now(&self) -> u64 {
        clock()
    }
    /// Waits about a millisecond.
    fn nap(&self) {
        sleep(1);
    }
}

/// What the proof saw, said as `blocked-dma=<it>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Blocked {
    /// The IOMMU logged the device's DMA at [`STRAY`].
    Yes,
    /// It logged a blocked DMA of the device at another address.
    Elsewhere,
    /// It logged nothing in any attempt, or the device did not reset again
    /// after one.
    No,
    /// No IOMMU serves the device, or it did not reset, so it was never sent.
    Untested,
}

impl fmt::Display for Blocked {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Yes => "yes",
            Self::Elsewhere => "elsewhere",
            Self::No => "no",
            Self::Untested => "untested",
        })
    }
}

/// Test mode only: sends `device` to [`STRAY`] until its IOMMU logs a
/// blocked DMA, at most three times, and says what it saw. A device that no
/// IOMMU serves is never even reset, so a machine without one never makes
/// the stray DMA; each attempt resets the device and first reads away the
/// faults left from before. The device is stopped on every path.
pub fn prove_blocked_dma(device: &mut impl StrayDma) -> Blocked {
    if device.blocked().is_err() {
        return Blocked::Untested;
    }
    let mut seen = Blocked::Untested;
    for _ in 0..STRAY_ATTEMPTS {
        if device.reset().is_err() || !cleared(device) {
            break;
        }
        device.stray();
        seen = match first_blocked(device) {
            Some(STRAY) => Blocked::Yes,
            Some(_) => Blocked::Elsewhere,
            None => Blocked::No,
        };
        if seen != Blocked::No {
            break;
        }
    }
    device.stop();
    seen
}

/// Test mode only, on a running `device` whose stray DMA its IOMMU was seen
/// to block: has it `forge` an interrupt by writing to
/// [`FORGED_INTERRUPT`], and says whether the IOMMU blocked it.
///
/// Tries again when nothing is logged, as [`prove_blocked_dma`] does.
pub fn prove_blocked_interrupt<D: StrayDma>(device: &mut D, forge: impl Fn(&mut D)) -> Blocked {
    let mut seen = Blocked::Untested;
    for _ in 0..STRAY_ATTEMPTS {
        if ARCH != "x86_64" || !cleared(device) {
            break;
        }
        forge(device);
        seen = match first_blocked(device) {
            Some(INTERRUPTS) => Blocked::Yes,
            Some(_) => Blocked::Elsewhere,
            None => Blocked::No,
        };
        if seen != Blocked::No {
            break;
        }
    }
    seen
}

/// Whether reading away at most [`STALE_FAULTS`] old faults of `device`
/// left none, which also needs an IOMMU to serve it.
fn cleared(device: &mut impl StrayDma) -> bool {
    (0..STALE_FAULTS)
        .map_while(|_| device.blocked().ok())
        .any(|blocked| blocked.is_none())
}

/// The first blocked DMA of `device` its IOMMU logs within [`STRAY_WAIT`].
fn first_blocked(device: &mut impl StrayDma) -> Option<u64> {
    let limit = device.now().saturating_add(STRAY_WAIT);
    loop {
        match device.blocked() {
            Ok(Some(address)) => return Some(address),
            _ if device.now() >= limit => return None,
            _ => device.nap(),
        }
    }
}

/// Writes `<driver> iommu blocked-dma=<blocked>` to `console`.
pub fn say_blocked(console: u64, driver: &str, blocked: Blocked) {
    say(console, driver, "dma", blocked);
}

/// Writes `<driver> iommu blocked-interrupt=<blocked>` to `console`.
pub fn say_blocked_interrupt(console: u64, driver: &str, blocked: Blocked) {
    say(console, driver, "interrupt", blocked);
}

/// Ends the proof of a disk's `driver`, which stops after it: when the
/// IOMMU blocked the stray DMA, first writes the cycles each `take` of a
/// page of memory for the device needed, as
/// `<driver> dma map-cycles=<cycles>,<cycles>,...`, and always what
/// [`say_blocked`] does, which readers of the log wait for. How they spread
/// is left to the report, to keep the drivers small.
///
/// `take` keeps the page, ten of them, and says whether it got one.
pub fn say_disk_proof(console: u64, driver: &str, blocked: Blocked, take: impl FnMut() -> bool) {
    if blocked == Blocked::Yes
        && let Some(taken) = cost(take)
    {
        let mut line = Text::<256>::new();
        line.add(format_args!("{driver} dma map-cycles="));
        for (index, cycles) in taken.iter().enumerate() {
            let comma = if index == 0 { "" } else { "," };
            line.add(format_args!("{comma}{cycles}"));
        }
        log(console, line.as_bytes());
    }
    say_blocked(console, driver, blocked);
}

/// The cycles each of [`TIMED_TAKES`] calls of `take` needed; `None` without
/// a cycle counter or once one is refused, the last tried.
fn cost(mut take: impl FnMut() -> bool) -> Option<[u64; TIMED_TAKES]> {
    let mut samples = [0; TIMED_TAKES];
    for sample in &mut samples {
        let start = cycles()?;
        if !take() {
            return None;
        }
        *sample = cycles()?.saturating_sub(start);
    }
    Some(samples)
}

fn say(console: u64, driver: &str, what: &str, blocked: Blocked) {
    let mut line = Text::<96>::new();
    let said = format_args!("{driver} iommu blocked-{what}={blocked}");
    if fmt::Write::write_fmt(&mut line, said).is_ok() {
        log(console, line.as_bytes());
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use std::string::ToString;

    use super::*;

    #[test]
    fn only_a_driver_that_has_interrupts_gets_them() {
        assert!(matches!(interrupts(false, &[9]), Ok(None)));
        assert!(matches!(interrupts(true, &[]), Ok(Some(_))));
    }

    #[test]
    fn names_the_step_and_the_error() {
        let failure = Err::<(), _>(Error::WouldBlock).step("reset").unwrap_err();
        assert_eq!(failure.to_string(), "failed at reset: WouldBlock");
    }

    #[test]
    #[cfg_attr(miri, ignore = "reads the CPU's cycle counter, which Miri cannot")]
    fn a_page_is_timed_ten_times_or_until_refused() {
        let timed = |most: usize| {
            let mut asked = 0_usize;
            let taken = cost(|| {
                asked = asked.saturating_add(1);
                asked <= most
            });
            (taken.is_some(), asked)
        };
        if cycles().is_some() {
            assert_eq!(timed(3), (false, 4));
            assert_eq!(timed(9), (false, 10));
            assert_eq!(timed(10), (true, 10));
        }
    }

    /// A device whose IOMMU logs, after each stray, the next of `logged`.
    struct Fake {
        resets: Result<(), Error>,
        /// Resets that succeed before every later one fails.
        resets_left: usize,
        /// Faults the IOMMU holds now; `Err` when none serves the device.
        faults: Result<std::vec::Vec<u64>, Error>,
        logged: std::vec::Vec<Option<u64>>,
        strays: usize,
        stopped: usize,
        clock: core::cell::Cell<u64>,
    }

    impl Fake {
        fn new(faults: &[u64], logged: &[Option<u64>]) -> Self {
            Self {
                resets: Ok(()),
                resets_left: usize::MAX,
                faults: Ok(faults.to_vec()),
                logged: logged.to_vec(),
                strays: 0,
                stopped: 0,
                clock: core::cell::Cell::new(0),
            }
        }
    }

    impl StrayDma for Fake {
        fn reset(&mut self) -> Result<(), Error> {
            if self.resets_left == 0 {
                return Err(Error::BadAddress);
            }
            self.resets_left = self.resets_left.saturating_sub(1);
            self.resets
        }

        fn stray(&mut self) {
            assert_eq!(self.stopped, 0, "a stray after the stop");
            let logged = self.logged.get(self.strays).copied().flatten();
            self.strays = self.strays.saturating_add(1);
            if let (Ok(faults), Some(address)) = (&mut self.faults, logged) {
                faults.push(address);
            }
        }

        fn stop(&mut self) {
            self.stopped = self.stopped.saturating_add(1);
        }

        fn blocked(&mut self) -> Result<Option<u64>, Error> {
            let faults = self.faults.as_mut().map_err(|error| *error)?;
            Ok((!faults.is_empty()).then(|| faults.remove(0)))
        }

        fn now(&self) -> u64 {
            self.clock.get()
        }

        fn nap(&self) {
            assert!(self.clock.get() < 1_000_000, "the wait never ends");
            self.clock.set(self.clock.get().saturating_add(1));
        }
    }

    #[test]
    fn a_dma_blocked_at_the_stray_address_is_a_yes() {
        let mut device = Fake::new(&[], &[Some(STRAY)]);
        assert_eq!(prove_blocked_dma(&mut device), Blocked::Yes);
        assert_eq!((device.strays, device.stopped), (1, 1));
    }

    #[test]
    fn old_faults_are_read_away_before_the_stray() {
        let mut device = Fake::new(&[0x1000, STRAY], &[Some(0x2000)]);
        assert_eq!(prove_blocked_dma(&mut device), Blocked::Elsewhere);
    }

    #[test]
    fn a_device_that_keeps_faulting_is_never_sent() {
        let mut device = Fake::new(&[0x1000; STALE_FAULTS + 1], &[Some(STRAY)]);
        assert_eq!(prove_blocked_dma(&mut device), Blocked::Untested);
        assert_eq!((device.strays, device.stopped), (0, 1));
    }

    #[test]
    fn without_an_iommu_or_a_reset_the_device_is_never_sent() {
        let mut device = Fake::new(&[], &[Some(STRAY)]);
        device.faults = Err(Error::NotFound);
        device.resets = Err(Error::BadAddress);
        assert_eq!(prove_blocked_dma(&mut device), Blocked::Untested);
        let mut device = Fake::new(&[], &[Some(STRAY)]);
        device.resets = Err(Error::WouldBlock);
        assert_eq!(prove_blocked_dma(&mut device), Blocked::Untested);
        assert_eq!(device.strays, 0);
    }

    #[test]
    fn a_missed_fault_is_tried_again_and_then_a_no() {
        let mut device = Fake::new(&[], &[None, Some(STRAY)]);
        assert_eq!(prove_blocked_dma(&mut device), Blocked::Yes);
        assert_eq!(device.strays, 2);
        let mut device = Fake::new(&[], &[]);
        assert_eq!(prove_blocked_dma(&mut device), Blocked::No);
        assert_eq!((device.strays, device.stopped), (STRAY_ATTEMPTS, 1));
        assert!(device.now() >= STRAY_WAIT * STRAY_ATTEMPTS as u64);
    }

    /// A reset that fails after a stray was sent cannot say it was never
    /// sent.
    #[test]
    fn a_reset_that_fails_after_a_stray_is_a_no() {
        let mut device = Fake::new(&[], &[]);
        device.resets_left = 1;
        assert_eq!(prove_blocked_dma(&mut device), Blocked::No);
        assert_eq!((device.strays, device.stopped), (1, 1));
    }

    #[test]
    fn only_a_blocked_interrupt_after_the_forged_one_is_a_yes() {
        let forged = |old: &[u64], logged: &[Option<u64>]| {
            let mut device = Fake::new(old, logged);
            let seen = prove_blocked_interrupt(&mut device, StrayDma::stray);
            assert_eq!(device.stopped, 0, "the device runs on");
            (seen, device.strays)
        };
        assert_eq!(forged(&[], &[Some(INTERRUPTS)]), (Blocked::Yes, 1));
        assert_eq!(forged(&[], &[None, Some(INTERRUPTS)]), (Blocked::Yes, 2));
        assert_eq!(forged(&[INTERRUPTS], &[None; 3]), (Blocked::No, 3));
        assert_eq!(forged(&[], &[Some(STRAY)]), (Blocked::Elsewhere, 1));
        let many = [STRAY; STALE_FAULTS + 1];
        assert_eq!(forged(&many, &[Some(INTERRUPTS)]), (Blocked::Untested, 0));
    }

    #[test]
    fn the_forged_interrupt_names_an_entry_no_table_has() {
        const ENTRIES: u64 = 256;
        let (remappable, with_subhandle) = (1 << 4, 1 << 3);
        assert_eq!(FORGED_INTERRUPT >> 20, 0xfee);
        assert_ne!(FORGED_INTERRUPT & remappable, 0);
        assert_eq!(FORGED_INTERRUPT & with_subhandle, 0);
        let intel = FORGED_INTERRUPT >> 5 & 0x7fff | (FORGED_INTERRUPT >> 2 & 1) << 15;
        assert_eq!(intel, 0xff00);
        let descriptor = 0x0200_0112_u32;
        let amd = u64::from(descriptor & 0x7ff);
        assert!(intel >= ENTRIES && amd >= ENTRIES);
    }

    #[test]
    fn each_outcome_reads_as_its_word() {
        let words = [
            Blocked::Yes,
            Blocked::Elsewhere,
            Blocked::No,
            Blocked::Untested,
        ]
        .map(|blocked| blocked.to_string());
        assert_eq!(words, ["yes", "elsewhere", "no", "untested"]);
    }
}
