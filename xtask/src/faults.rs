//! The exceptions that end the runs of the `fault` program whose number names
//! an instruction.
//!
//! Intel and AMD do not raise the same one for every instruction, and under
//! KVM the CPU is the host's: the CI gives a job either. A scenario that named
//! the exception itself would pass or fail by luck, so every scenario asks
//! this table, whose rows come from both makers' manuals.

/// A run of `fault` with the argument `number`, which raises `kind` of
/// `adkos_user::Fault` and ends by one of `exceptions`: more than one where
/// the makers differ.
pub struct Fault {
    number: u64,
    kind: &'static str,
    exceptions: &'static [&'static str],
}

const fn row(number: u64, kind: &'static str, exceptions: &'static [&'static str]) -> Fault {
    Fault {
        number,
        kind,
        exceptions,
    }
}

const FAULTS: &[Fault] = &[
    row(1, "ReadKernel", &["page-fault"]),
    row(2, "Privileged", &["general-protection"]),
    row(3, "WriteCode", &["page-fault"]),
    row(4, "ReadCounter", &["general-protection"]),
    row(7, "Vector", &["invalid-opcode"]),
    row(8, "FloatingPoint", &["device-not-available"]),
    row(12, "OldEntry", &["general-protection"]),
    row(13, "Sysenter", &["general-protection", "invalid-opcode"]),
    row(14, "SteppedCall", &["debug"]),
];

/// The row of `fault number`.
pub fn run(number: u64) -> Result<&'static Fault, String> {
    FAULTS
        .iter()
        .find(|fault| fault.number == number)
        .ok_or_else(|| format!("no row says how `fault {number}` ends"))
}

impl Fault {
    /// Whether `line` says that the kernel killed the program for an
    /// exception of the row.
    pub fn killed(&self, line: &str) -> bool {
        line.split_once(" killed ")
            .and_then(|(_, rest)| rest.split_whitespace().next())
            .is_some_and(|exception| self.exceptions.contains(&exception))
    }

    /// How the run ends, to say it when it did not.
    pub fn ending(&self) -> String {
        let Self { number, kind, .. } = self;
        let exceptions = self.exceptions.join(" or ");
        format!("`fault {number}` ({kind}) ends by {exceptions}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROGRAM: &str = include_str!("../../user/src/bin/fault.rs");
    /// The sources that read what the machine writes.
    const READERS: &[&str] = &[include_str!("scenarios.rs"), include_str!("chaos.rs")];
    const EXCEPTIONS: &str = include_str!("../../core/src/arch/x86_64/interrupts.rs");
    /// The exception whose name the sources also use for something else.
    const ALSO_A_WORD: &str = "debug";
    /// Returns unless a segment register was left loaded.
    const RETURNS: &str = "Segments";

    /// Each `<number> => Fault::<kind>,` of the program: an arm written
    /// another way is not seen, and [`run`] refuses its number.
    fn runs() -> Vec<(u64, &'static str)> {
        PROGRAM
            .lines()
            .filter_map(|line| line.trim().split_once(" => Fault::"))
            .filter_map(|(number, kind)| Some((number.parse().ok()?, kind.trim_end_matches(','))))
            .filter(|(_, kind)| *kind != RETURNS)
            .collect()
    }

    #[test]
    fn every_fault_of_the_program_has_its_row() {
        let rows: Vec<_> = FAULTS.iter().map(|row| (row.number, row.kind)).collect();
        assert_eq!(rows, runs());
    }

    #[test]
    fn every_exception_is_one_the_kernel_names() {
        for exception in FAULTS.iter().flat_map(|row| row.exceptions) {
            let name = format!("\"{exception}\",");
            assert!(EXCEPTIONS.contains(&name), "{exception}");
        }
    }

    #[test]
    fn a_kill_counts_on_either_maker_and_for_no_other_exception() {
        let sysenter = run(13).unwrap();
        for exception in ["general-protection", "invalid-opcode"] {
            assert!(sysenter.killed(&format!("process 9 says killed {exception}")));
        }
        for line in [
            "process 9 says killed page-fault",
            "process 9 says killed",
            "process 9 says exited code=13",
        ] {
            assert!(!sysenter.killed(line), "{line}");
        }
        assert!(!run(12).unwrap().killed("says killed invalid-opcode"));
        assert!(run(11).is_err());
    }

    /// A scenario that names the exception itself may hold for one maker only.
    /// `exception <name>` is the kernel's own fault, not a program's.
    #[test]
    fn no_scenario_names_the_exception_of_an_instruction() {
        for source in READERS {
            let checks = source.split("#[cfg(test)]\nmod tests").next().unwrap();
            for exception in FAULTS.iter().flat_map(|row| row.exceptions) {
                let checks = checks.replace(&format!("exception {exception}"), "");
                let named = match *exception {
                    ALSO_A_WORD => format!("killed {exception}"),
                    _ => (*exception).to_owned(),
                };
                assert!(!checks.contains(&named), "{exception}: ask faults::run");
            }
        }
    }
}
