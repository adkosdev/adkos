use alloc::format;
use alloc::string::ToString;
use alloc::vec::Vec;
use core::cell::RefCell;

use adkos_protocols::install::{Disk, Partition, SINCE};
use adkos_wire::List;

use super::*;
use crate::prompt::Person;

const FITS: &str = "name=machine tpm=yes iommu=yes remapping=yes\n";

/// An install service with `disks`, on a machine whose record is `record`.
struct Machine {
    record: Result<&'static str, Error>,
    disks: Vec<Disk<'static>>,
    /// The fault of a dry step, of the list and of the real step.
    faults: [Option<Fault>; 3],
    /// What each disk holds.
    held: Contents,
    calls: RefCell<Vec<String>>,
}

fn machine(disks: &[Disk<'static>]) -> Machine {
    Machine {
        record: Ok(FITS),
        disks: disks.to_vec(),
        faults: [None; 3],
        held: Contents::Volume,
        calls: RefCell::default(),
    }
}

impl Installer for Machine {
    fn machine<'r>(&self, _: &'r mut [u8; MAX_MESSAGE]) -> Result<&'r str, Error> {
        self.record
    }

    fn call<'b, T: Wire<'b>>(
        &self,
        request: &Request<'_>,
        reply: &'b mut [u8; MAX_MESSAGE],
        _: &'b mut u64,
    ) -> Result<T, Fault> {
        self.calls.borrow_mut().push(format!("{request:?}"));
        let [dry, list, real] = self.faults;
        let (fault, written) = match request {
            Request::Disks(_) => {
                let disks = List::from_slice(&self.disks).unwrap();
                let listed = DisksResponse::default().with_disks(disks);
                (list, adkos_wire::encode(&listed, SINCE, reply, &mut []))
            }
            Request::Install(install) => {
                let part = Partition::default()
                    .with_kind(Text("esp"))
                    .with_first(2048)
                    .with_sectors(4096);
                let planned =
                    InstallResponse::default().with_partitions(List::from_slice(&[part]).unwrap());
                let fault = if install.dry { dry } else { real };
                (fault, adkos_wire::encode(&planned, SINCE, reply, &mut []))
            }
            Request::Erase(erase) => {
                let answer = EraseResponse::default().with_held(self.held);
                let fault = if erase.dry { dry } else { real };
                (fault, adkos_wire::encode(&answer, SINCE, reply, &mut []))
            }
            _ => panic!("no other call is made"),
        };
        if let Some(fault) = fault {
            return Err(fault);
        }
        Ok(adkos_wire::decode(&reply[..written.unwrap().0], &[], SINCE).unwrap())
    }
}

fn disk(name: &'static str, serial: &'static str, model: &'static str) -> Disk<'static> {
    Disk::default()
        .with_name(Text(name))
        .with_sectors(10)
        .with_serial(Text(serial))
        .with_model(Text(model))
}

fn wanted(mode: InstallMode) -> Install<'static> {
    Install {
        disk: "nvme0",
        dry: false,
        mode,
    }
}

/// What a person who types `typed` sees after `install disk`.
fn run(machine: &Machine, request: &Install<'_>, typed: &[&str]) -> Person {
    let mut person = Person::typing(typed);
    install_disk(machine, request, &mut person).unwrap();
    assert!(person.is_done(), "a line was not asked for");
    person
}

fn call(mode: Mode, confirmation: &str, dry: bool) -> String {
    let install = InstallRequest::default()
        .with_name(Text("nvme0"))
        .with_confirmation(Text(confirmation))
        .with_dry(dry)
        .with_mode(mode);
    format!("{:?}", Request::Install(install))
}

fn listing() -> String {
    format!("{:?}", Request::Disks(DisksRequest::default()))
}

#[test]
fn a_disk_is_erased_only_with_what_the_person_types_after_seeing_it() {
    let plan = "kind=esp first=2048 sectors=4096\n";
    for (serial, model, what) in [
        (
            "A1B2",
            "Fast",
            "the end of its serial number that ls disk shows",
        ),
        ("", "Fast", "its model as ls disk shows it"),
        ("", "", "its name"),
    ] {
        let machine = machine(&[
            disk("sata0", "Z", "").with_sectors(20),
            disk("nvme0", serial, model),
        ]);
        let person = run(&machine, &wanted(InstallMode::Strict), &["typed"]);
        assert_eq!(
            person.seen,
            format!(
                "{plan}this erases nvme0 (5120 bytes); to go on, type {what}:\ninstalled on nvme0\n"
            )
        );
        assert_eq!(person.shown, [true]);
        assert_eq!(
            *machine.calls.borrow(),
            [
                call(Mode::Strict, "", true),
                listing(),
                call(Mode::Strict, "typed", false)
            ]
        );
    }
}

#[test]
fn an_insecure_mode_warns_before_the_question() {
    for (mode, sent, record) in [
        (
            InstallMode::NoIommu,
            Mode::NoIommu,
            "name=machine tpm=yes iommu=no\n",
        ),
        (InstallMode::UnprovenTpm, Mode::UnprovenTpm, FITS),
    ] {
        let mut machine = machine(&[disk("nvme0", "A1B2", "")]);
        machine.record = Ok(record);
        let person = run(&machine, &wanted(mode), &["A1B2"]);
        let warning = format!("{}\nthis erases nvme0", mode.warning().unwrap());
        assert!(person.seen.contains(&warning), "{}", person.seen);
        let calls = machine.calls.borrow();
        assert_eq!(calls.last(), Some(&call(sent, "A1B2", false)));
    }
}

#[test]
fn a_dry_install_only_shows_the_partitions() {
    let machine = machine(&[disk("nvme0", "A1B2", "")]);
    let dry = Install {
        dry: true,
        ..wanted(InstallMode::Strict)
    };
    let person = run(&machine, &dry, &[]);
    assert_eq!(person.seen, "kind=esp first=2048 sectors=4096\n");
    assert_eq!(*machine.calls.borrow(), [call(Mode::Strict, "", true)]);
}

#[test]
fn a_machine_that_does_not_fit_reaches_no_disk() {
    let denied =
        "error: the shell may not read sys machine, so it cannot tell whether adkos fits here\n";
    let absent =
        "error: the kernel has no sys machine record, so it cannot tell whether adkos fits here\n";
    for (record, seen) in [
        (
            Ok("name=machine tpm=no iommu=yes remapping=yes\n"),
            "error: no TPM 2.0",
        ),
        (
            Ok("name=machine tpm=yes iommu=no\n"),
            "error: no IOMMU with interrupt remapping",
        ),
        (Err(Error::AccessDenied), denied),
        (Err(Error::NotFound), absent),
        (
            Err(Error::NoMemory),
            "error: the kernel did not answer sys machine\n",
        ),
    ] {
        let mut machine = machine(&[disk("nvme0", "A1B2", "")]);
        machine.record = record;
        let person = run(&machine, &wanted(InstallMode::Strict), &[]);
        assert!(person.seen.starts_with(seen), "{}", person.seen);
        assert!(machine.calls.borrow().is_empty());

        let mut person = Person::default();
        check_machine(&machine, &mut person).unwrap();
        assert!(person.seen.starts_with(seen), "{}", person.seen);
    }
    let mut person = Person::default();
    check_machine(&machine(&[]), &mut person).unwrap();
    assert_eq!(person.seen, "the machine can be installed on\n");
}

#[test]
fn a_step_that_fails_stops_the_install_and_says_why() {
    let failed = Some(Fault::Failed(Failure::NotFound));
    let missing = format!("error: {}\n", install::explain(Failure::NotFound));
    let nvme = disk("nvme0", "A1B2", "");
    for (disks, faults, typed, seen, calls) in [
        (&[nvme][..], [failed, None, None], &[][..], &*missing, 1),
        (&[nvme], [None, failed, None], &[], UNLISTED, 2),
        (&[disk("sata0", "", "")], [None; 3], &[], &*missing, 2),
        (&[nvme], [None, None, failed], &["A1B2"], &*missing, 3),
    ] {
        let mut machine = machine(disks);
        machine.faults = faults;
        let person = run(&machine, &wanted(InstallMode::Strict), typed);
        assert!(person.seen.trim().ends_with(seen.trim()), "{}", person.seen);
        assert!(!person.seen.contains("installed on"), "{}", person.seen);
        assert_eq!(machine.calls.borrow().len(), calls);
    }
}

#[test]
fn an_install_cut_short_says_the_disk_may_be_partly_written() {
    let mut machine = machine(&[disk("nvme0", "A1B2", "")]);
    machine.faults[2] = Some(Fault::Channel(Error::NoMemory));
    let person = run(&machine, &wanted(InstallMode::Strict), &["A1B2"]);
    let partly = "error: the install service stopped answering; nvme0 may be partly written, install again\n";
    assert!(person.seen.ends_with(partly), "{}", person.seen);
}

#[test]
fn a_console_lost_at_the_question_installs_nothing() {
    let machine = machine(&[disk("nvme0", "A1B2", "")]);
    let mut person = Person::default();
    let installed = install_disk(&machine, &wanted(InstallMode::Strict), &mut person);
    assert_eq!(installed, Err(fmt::Error));
    assert_eq!(machine.calls.borrow().len(), 2);
}

#[test]
fn a_disk_is_not_erased_while_older_keys_could_answer() {
    let machine = machine(&[disk("nvme0", "A1B2", "")]);
    let mut person = Person::stuck(&["A1B2"]);
    install_disk(&machine, &wanted(InstallMode::Strict), &mut person).unwrap();
    let kept = "error: the keys typed before could not be dropped\n";
    assert!(person.seen.ends_with(kept), "{}", person.seen);
    assert!(!person.is_done());
    assert_eq!(machine.calls.borrow().len(), 2);
}

/// What a person who types `typed` sees after `erase disk nvme0`.
fn erase(machine: &Machine, dry: bool, typed: &[&str]) -> Person {
    let mut person = Person::typing(typed);
    let request = Erase { disk: "nvme0", dry };
    erase_disk(machine, request, &mut person).unwrap();
    assert!(person.is_done(), "a line was not asked for");
    person
}

fn erase_call(confirmation: &str, dry: bool) -> String {
    let erase = EraseRequest::default()
        .with_name(Text("nvme0"))
        .with_confirmation(Text(confirmation))
        .with_dry(dry);
    format!("{:?}", Request::Erase(erase))
}

#[test]
fn a_disk_is_erased_only_once_the_person_reads_what_goes_and_types_its_end() {
    let emptied = format!("nvme0 {EMPTIED}");
    for (held, says, ends) in [
        (Contents::Volume, VOLUME, "erased nvme0"),
        (Contents::None, NO_VOLUME, "erased nvme0"),
        (Contents::Unlisted, UNLISTED_VOLUME, &emptied),
    ] {
        let mut machine = machine(&[disk("nvme0", "A1B2", "Fast")]);
        machine.held = held;
        machine.record = Err(Error::NotFound);
        let person = erase(&machine, false, &["typed"]);
        assert_eq!(
            person.seen,
            format!(
                "nvme0 {says}\nthis erases nvme0 (5120 bytes); to go on, type the end of its serial number that ls disk shows:\n{ends}\n"
            )
        );
        assert_eq!(
            *machine.calls.borrow(),
            [erase_call("", true), listing(), erase_call("typed", false)]
        );
        machine.calls.borrow_mut().clear();
        assert_eq!(erase(&machine, true, &[]).seen, format!("nvme0 {says}\n"));
        assert_eq!(*machine.calls.borrow(), [erase_call("", true)]);
    }
}

#[test]
fn a_line_too_long_to_name_a_disk_is_not_sent() {
    let (longest, longer) = ("x".repeat(MODEL), "x".repeat(MODEL + 1));
    let refused = format!("error: {}\n", install::explain(Failure::Unconfirmed));
    let machine = machine(&[disk("nvme0", "A1B2", "")]);
    let erased = erase(&machine, false, &[&longer]);
    let installed = run(&machine, &wanted(InstallMode::Strict), &[&longer]);
    for person in [erased, installed] {
        assert!(person.seen.ends_with(&refused), "{}", person.seen);
    }
    assert_eq!(machine.calls.borrow().len(), 4);
    let erased = erase(&machine, false, &[&longest]);
    assert!(erased.seen.ends_with("erased nvme0\n"), "{}", erased.seen);
}

#[test]
fn an_erase_that_fails_never_says_the_disk_is_erased() {
    let failed = |failure| Some(Fault::Failed(failure));
    let refused = |failure| format!("error: {}\n", install::explain(failure));
    let again =
        "error: nvme0 did not take it all, so what it held may still open; erase it again\n";
    let nvme = disk("nvme0", "A1B2", "");
    for (faults, typed, seen, calls) in [
        (
            [failed(Failure::Own), None, None],
            &[][..],
            &*refused(Failure::Own),
            1,
        ),
        ([None, failed(Failure::Failed), None], &[], UNLISTED, 2),
        (
            [None, None, failed(Failure::Unconfirmed)],
            &["x"],
            &*refused(Failure::Unconfirmed),
            3,
        ),
        ([None, None, failed(Failure::Failed)], &["A1B2"], again, 3),
        (
            [None, None, Some(Fault::Channel(Error::NoMemory))],
            &["A1B2"],
            again,
            3,
        ),
    ] {
        let mut machine = machine(&[nvme]);
        machine.faults = faults;
        let person = erase(&machine, false, typed);
        assert!(person.seen.trim().ends_with(seen.trim()), "{}", person.seen);
        assert!(!person.seen.contains("erased nvme0"), "{}", person.seen);
        assert_eq!(machine.calls.borrow().len(), calls);
    }
}

#[test]
fn a_refusal_says_why() {
    for (fault, seen) in [
        (
            Fault::Status(1),
            "error: only the install image installs on a disk or erases one; this one does not\n",
        ),
        (
            Fault::Channel(Error::NoMemory),
            "error: the install service could not be reached: NoMemory\n",
        ),
    ] {
        let mut person = Person::default();
        install_fault(fault, &mut person).unwrap();
        assert_eq!(person.seen, seen);
    }
}

#[test]
fn ls_disk_gives_a_record_for_each_disk() {
    let mut machine = machine(&[
        disk("nvme0", "A1 B2", "Fast disk").with_own(true),
        disk("sata0", "", ""),
    ]);
    assert_eq!(
        disks(&machine),
        Ok("name=nvme0 size=5120 serial=A1_B2 own=yes model=Fast_disk\nname=sata0 size=5120 serial= own=no model=\n".to_string())
    );
    machine.faults[1] = Some(Fault::Status(1));
    assert_eq!(disks(&machine), Err(Fault::Status(1)));
}
