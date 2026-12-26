//! `ls disk` and `install disk` at the shell: what the person is shown and
//! asked before a disk is erased, and what the install service is asked then.
//!
//! Attack: `mutants user/src/install_steps.rs`

use alloc::string::String;
use core::fmt;

use adkos_console::MAX_LINE;
use adkos_protocols::block::SECTOR;
use adkos_protocols::install::{
    DisksRequest, DisksResponse, Failure, InstallRequest, InstallResponse, Mode, Request,
};
use adkos_shell::disk::{Install, InstallMode, disk_record, machine_problem};
use adkos_wire::{Text, Wire};

use crate::prompt::Console;
use crate::{Error, MAX_MESSAGE, install, protocol};

/// Why the install service did not do what it was asked.
type Fault = protocol::Fault<Failure>;

/// What the shell says when the install service lists no disks.
pub const UNLISTED: &str = "the install service did not list the disks";

/// The install service, and the kernel's record of the machine.
pub trait Installer {
    /// The kernel's `sys/machine` record, which says whether the machine has
    /// the TPM and the IOMMU the base requires.
    fn machine<'r>(&self, reply: &'r mut [u8; MAX_MESSAGE]) -> Result<&'r str, Error>;
    /// Sends `request` to the install service and decodes its answer as `T`.
    fn call<'b, T: Wire<'b>>(
        &self,
        request: &Request<'_>,
        reply: &'b mut [u8; MAX_MESSAGE],
        slot: &'b mut u64,
    ) -> Result<T, Fault>;
}

/// The records of `ls disk`, one per disk, which `install` answers in
/// install mode.
pub fn disks(installer: &impl Installer) -> Result<String, Fault> {
    let (mut reply, mut slot) = ([0; MAX_MESSAGE], 0);
    let answer = ask_disks(installer, &mut reply, &mut slot)?;
    let mut records = String::new();
    for disk in answer.disks.as_slice() {
        let size = disk.sectors.saturating_mul(SECTOR as u64);
        infallible(disk_record(
            &mut records,
            (disk.name.0, size),
            disk.serial.0,
            disk.own,
            disk.model.0,
        ));
    }
    Ok(records)
}

fn ask_disks<'r>(
    installer: &impl Installer,
    reply: &'r mut [u8; MAX_MESSAGE],
    slot: &'r mut u64,
) -> Result<DisksResponse<'r>, Fault> {
    let request = Request::Disks(DisksRequest::default());
    installer.call(&request, reply, slot)
}

/// Says whether adkos fits this machine as a `strict` install.
pub fn check_machine(installer: &impl Installer, console: &mut impl Console) -> fmt::Result {
    match problem(installer, InstallMode::Strict) {
        Ok(()) => writeln!(console, "the machine can be installed on"),
        Err(why) => writeln!(console, "error: {why}"),
    }
}

/// Fails with why this machine has not what `mode` needs.
fn problem(installer: &impl Installer, mode: InstallMode) -> Result<(), &'static str> {
    let mut reply = [0; MAX_MESSAGE];
    let records = installer.machine(&mut reply).map_err(unread_machine)?;
    machine_problem(records, mode).map_or(Ok(()), Err)
}

/// `install disk`: stops on a machine without what its mode needs (see
/// [`machine_problem`]), shows the partitions `install` would write, and unless
/// `--dry` asks the person to type back what names the disk for good and
/// installs.
pub fn install_disk(
    installer: &impl Installer,
    request: &Install<'_>,
    console: &mut impl Console,
) -> fmt::Result {
    if let Err(why) = problem(installer, request.mode) {
        return writeln!(console, "error: {why}");
    }
    if let Err(fault) = ask_install(installer, request, None, console) {
        return install_fault(fault, console);
    }
    if request.dry {
        return Ok(());
    }
    let (mut reply, mut slot) = ([0; MAX_MESSAGE], 0);
    let Ok(listed) = ask_disks(installer, &mut reply, &mut slot) else {
        return writeln!(console, "error: {UNLISTED}");
    };
    let Some(disk) = listed
        .disks
        .as_slice()
        .iter()
        .find(|disk| disk.name.0 == request.disk)
    else {
        return install_fault(Fault::Failed(Failure::NotFound), console);
    };
    let what = match (disk.serial.0.is_empty(), disk.model.0.is_empty()) {
        (false, _) => "the end of its serial number that ls disk shows",
        (true, false) => "its model as ls disk shows it",
        (true, true) => "its name",
    };
    let size = disk.sectors.saturating_mul(SECTOR as u64);
    if let Some(warning) = request.mode.warning() {
        writeln!(console, "{warning}")?;
    }
    if console.drop_pending().is_err() {
        return writeln!(console, "error: the keys typed before could not be dropped");
    }
    writeln!(
        console,
        "this erases {} ({size} bytes); to go on, type {what}:",
        request.disk
    )?;
    let mut typed = [0; MAX_LINE];
    let confirmation = console.ask(&mut typed, true)?;
    match ask_install(installer, request, Some(confirmation), console) {
        Ok(()) => writeln!(console, "installed on {}", request.disk),
        Err(Fault::Channel(_)) => writeln!(
            console,
            "error: the install service stopped answering; {} may be partly written, install again",
            request.disk
        ),
        Err(fault) => install_fault(fault, console),
    }
}

/// Writes why `install` refused a step.
fn install_fault(fault: Fault, console: &mut impl Console) -> fmt::Result {
    match fault {
        Fault::Failed(failure) => {
            writeln!(console, "error: {}", install::explain(failure))
        }
        Fault::Status(_) => {
            writeln!(
                console,
                "error: only the install image installs; this one does not"
            )
        }
        Fault::Channel(Error::TimedOut) => writeln!(
            console,
            "error: the install service did not answer in time; it may still be writing to the disk"
        ),
        Fault::Channel(error) => writeln!(
            console,
            "error: the install service could not be reached: {error:?}"
        ),
    }
}

/// Why the kernel's machine record could not be read.
fn unread_machine(error: Error) -> &'static str {
    match error {
        Error::AccessDenied => {
            "the shell may not read sys machine, so it cannot tell whether adkos fits here"
        }
        Error::NotFound => {
            "the kernel has no sys machine record, so it cannot tell whether adkos fits here"
        }
        _ => "the kernel did not answer sys machine",
    }
}

/// Asks `install` to install as `request` says once `confirmation` names
/// the disk, or without one only for the partitions it would write, and
/// shows those.
fn ask_install(
    installer: &impl Installer,
    request: &Install<'_>,
    confirmation: Option<&str>,
    console: &mut impl Console,
) -> Result<(), Fault> {
    let mode = match request.mode {
        InstallMode::Strict => Mode::Strict,
        InstallMode::NoIommu => Mode::NoIommu,
        InstallMode::UnprovenTpm => Mode::UnprovenTpm,
    };
    let call = Request::Install(
        InstallRequest::default()
            .with_name(Text(request.disk))
            .with_confirmation(Text(confirmation.unwrap_or_default()))
            .with_dry(confirmation.is_none())
            .with_mode(mode),
    );
    let (mut reply, mut slot) = ([0; MAX_MESSAGE], 0);
    let planned: InstallResponse<'_> = installer.call(&call, &mut reply, &mut slot)?;
    if confirmation.is_none() {
        for part in planned.partitions.as_slice() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the disk is erased only after a question on the same console, whose failure stops the install"
            )]
            let _ = writeln!(
                console,
                "kind={} first={} sectors={}",
                part.kind.0, part.first, part.sectors
            );
        }
    }
    Ok(())
}

/// Takes the result of writing to a string, which never fails.
const fn infallible(_: fmt::Result) {}

#[cfg(test)]
mod tests;
