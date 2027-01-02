//! The registers of the guest as QEMU's monitor prints them.
//!
//! Part of what it prints depends on the host: under KVM the CPU is the
//! host's, and Intel and AMD keep different things in what the kernel cleared.
//! The CI gives a job either, so a scenario that compared the text itself
//! would pass or fail by luck. Every reading is therefore a function of
//! [`Registers`], tested over what each kind of host printed for the same
//! kernel (`HOSTS`), and [`crate::qemu::Session::monitor`] refuses to
//! print the registers for anyone else.

use std::fmt;

pub const ASK_FIRST_CPU: &str = "info registers";
pub const ASK_EVERY_CPU: &str = "info registers -a";

/// Whether `command` makes the monitor print registers, all of them or one.
pub fn asks(command: &str) -> bool {
    command
        .split_whitespace()
        .any(|word| word == "registers" || word.contains('$'))
}

pub struct Registers(String);

impl fmt::Display for Registers {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Registers {
    pub fn new(printed: String) -> Self {
        Self(printed)
    }

    /// The first `RIP=` or, outside long mode, `EIP=`.
    pub fn instruction_pointer(&self) -> Option<String> {
        self.values("RIP=")
            .chain(self.values("EIP="))
            .next()
            .map(|value| format!("0x{value}"))
    }

    /// Whether a CPU was running a program.
    pub fn in_user_mode(&self) -> bool {
        self.values("CPL=").any(|level| level == "3")
    }

    /// The flags of each CPU.
    pub fn flags(&self) -> Vec<u64> {
        self.values("RFL=")
            .filter_map(|flags| u64::from_str_radix(flags, 16).ok())
            .collect()
    }

    /// The address of the first CPU's task state.
    pub fn task_state(&self) -> Option<u64> {
        let (_, rest) = self.0.split_once("TR =")?;
        u64::from_str_radix(rest.split_whitespace().nth(1)?, 16).ok()
    }

    /// The first mode that not all of `cpus` CPUs have as the kernel sets it.
    pub fn mode_not_set(&self, cpus: usize) -> Option<String> {
        let modes = [
            "EFER=0000000000000d01",
            "CR0=80010035 ",
            "CR4=00300060",
            "DR7=0000000000000400",
        ];
        let without_table = self
            .0
            .lines()
            .filter(|line| has_no_local_table(line))
            .count();
        modes
            .map(|mode| (mode, self.0.matches(mode).count()))
            .into_iter()
            .chain([("no local descriptor table", without_table)])
            .find(|(_, found)| *found != cpus)
            .map(|(mode, found)| format!("{found} of {cpus} CPUs have {mode}"))
    }

    fn values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.0
            .split_whitespace()
            .filter_map(move |field| field.strip_prefix(name))
    }
}

/// Whether `line` is that of a local descriptor table that no selector can
/// reach. What a CPU keeps of one that was cleared depends on its maker, under
/// KVM the host's: Intel marks it not present, AMD and QEMU empty it.
fn has_no_local_table(line: &str) -> bool {
    const PRESENT: u32 = 1 << 15;
    let fields: Vec<_> = line.split_whitespace().collect();
    let ["LDT=0000", _, limit, attributes, ..] = fields[..] else {
        return false;
    };
    let not_present =
        u32::from_str_radix(attributes, 16).is_ok_and(|attributes| attributes & PRESENT == 0);
    limit == "00000000" || not_present
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What each kind of host printed for the two CPUs of a machine that had
    /// booted to the shell, up to EFER, and whether one was in user mode.
    const HOSTS: &[(&str, &str, bool)] = &[
        (
            "KVM on Intel",
            include_str!("registers/kvm-intel.txt"),
            false,
        ),
        ("KVM on AMD", include_str!("registers/kvm-amd.txt"), false),
        ("no KVM", include_str!("registers/emulated.txt"), true),
    ];

    #[test]
    fn every_reading_is_the_same_on_every_host() {
        for &(host, printed, user_mode) in HOSTS {
            let registers = Registers::new(printed.to_owned());
            assert_eq!(registers.mode_not_set(2), None, "{host}");
            assert!(registers.instruction_pointer().is_some(), "{host}");
            assert_eq!(registers.in_user_mode(), user_mode, "{host}");
            assert_eq!(registers.flags().len(), 2, "{host}");
            let kernel_half = 0xffff_8000_0000_0000;
            assert!(registers.task_state() >= Some(kernel_half), "{host}");
        }
    }

    #[test]
    fn a_mode_the_firmware_left_is_found_on_every_host() {
        for &(host, printed, _) in HOSTS {
            let table = printed
                .lines()
                .find(|line| line.starts_with("LDT="))
                .unwrap();
            for (kept, left) in [
                ("EFER=0000000000000d01", "EFER=0000000000000d00"),
                ("CR0=80010035", "CR0=80050035"),
                ("CR4=00300060", "CR4=00300068"),
                ("DR7=0000000000000400", "DR7=0000000000000700"),
                (
                    table,
                    "LDT=0000 0000000000000000 0000ffff 00008200 DPL=0 LDT",
                ),
                (
                    table,
                    "LDT=0028 0000000000000000 00000000 00008200 DPL=0 LDT",
                ),
            ] {
                let on_one = Registers::new(printed.replacen(kept, left, 1));
                assert!(on_one.mode_not_set(2).is_some(), "{host}: {left}");
            }
        }
    }

    #[test]
    fn every_way_to_ask_for_registers_is_found() {
        for command in [ASK_FIRST_CPU, ASK_EVERY_CPU, " info  registers", "p $cr4"] {
            assert!(asks(command), "{command}");
        }
        assert!(!asks("info tlb"));
    }

    #[test]
    fn reads_a_cpu_outside_long_mode_or_in_a_program() {
        let real = Registers::new("EIP=0000fff0 EFL=00000002".to_owned());
        assert_eq!(real.instruction_pointer().as_deref(), Some("0x0000fff0"));
        assert_eq!(real.task_state(), None);
        let program = Registers::new("RIP=0000000000401000 RFL=00000202 CPL=3".to_owned());
        assert!(program.in_user_mode());
        assert_eq!(program.flags(), [0x202]);
        assert_eq!(
            Registers::new("(qemu) ".to_owned()).instruction_pointer(),
            None
        );
    }
}
