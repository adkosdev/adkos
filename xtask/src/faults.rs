//! The exception that ends each run of the `fault` program.
//!
//! Intel and AMD do not raise the same one for every instruction, and under
//! KVM the CPU is the host's: the CI gives a job either. A scenario that named
//! the exception itself would pass or fail by luck, so every scenario asks
//! this table, whose rows come from both makers' manuals.

/// A run of `fault` with the argument `number`, which raises `kind` of
/// `adkos_user::Fault`.
pub struct Fault {
    number: u64,
    kind: &'static str,
    intel: &'static str,
    amd: &'static str,
}

const fn same(number: u64, kind: &'static str, exception: &'static str) -> Fault {
    Fault {
        number,
        kind,
        intel: exception,
        amd: exception,
    }
}

const FAULTS: &[Fault] = &[
    same(1, "ReadKernel", "page-fault"),
    same(2, "Privileged", "general-protection"),
    same(3, "WriteCode", "page-fault"),
    same(4, "ReadCounter", "general-protection"),
    same(7, "Vector", "invalid-opcode"),
    same(8, "FloatingPoint", "device-not-available"),
    same(12, "Syscall", "invalid-opcode"),
    Fault {
        number: 13,
        kind: "Sysenter",
        intel: "general-protection",
        amd: "invalid-opcode",
    },
];

/// The row of `fault number`.
pub fn run(number: u64) -> Result<&'static Fault, String> {
    FAULTS
        .iter()
        .find(|fault| fault.number == number)
        .ok_or_else(|| format!("no row says how `fault {number}` ends"))
}

impl Fault {
    /// Whether `line` says that the kernel killed the program for the
    /// exception that a CPU of either maker raises.
    pub fn killed(&self, line: &str) -> bool {
        line.split_once(" killed ")
            .and_then(|(_, rest)| rest.split_whitespace().next())
            .is_some_and(|exception| [self.intel, self.amd].contains(&exception))
    }

    /// How the run ends, to say it when it did not.
    pub fn ending(&self) -> String {
        let Self {
            number,
            kind,
            intel,
            amd,
        } = self;
        format!("`fault {number}` ({kind}) ends by {intel} on Intel and by {amd} on AMD")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROGRAM: &str = include_str!("../../user/src/bin/fault.rs");
    const SCENARIOS: &str = include_str!("scenarios.rs");
    const EXCEPTIONS: &str = include_str!("../../core/src/arch/x86_64/interrupts.rs");
    /// Returns unless a segment register was left loaded.
    const RETURNS: &str = "Segments";

    /// Each `<number> => Fault::<kind>,` of the program.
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
        for exception in FAULTS.iter().flat_map(|row| [row.intel, row.amd]) {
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
        assert!(!run(12).unwrap().killed("says killed general-protection"));
        assert!(run(11).is_err());
    }

    /// A scenario that names the exception itself may hold for one maker only.
    #[test]
    fn no_scenario_names_the_exception_of_an_instruction() {
        let (scenarios, _) = SCENARIOS.split_once("#[cfg(test)]\nmod tests").unwrap();
        for exception in FAULTS.iter().flat_map(|row| [row.intel, row.amd]) {
            let named = format!("killed {exception}");
            assert!(!scenarios.contains(&named), "{named}: ask faults::run");
        }
    }
}
