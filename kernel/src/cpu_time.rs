//! Splits the time between two timer ticks of a CPU into the CPU's own and the time a hypervisor
//! ran other work while the CPU was ready to run (stolen time). A machine that only counted
//! ticks would count the stolen time as its own work: its clock runs on while it waits. A tick
//! that finds the CPU idle keeps all the time as idle: what a hypervisor steals from an idle CPU,
//! such as the wait for a core after its timer wakes it, is not work it was kept from. Each
//! architecture reads its own counters (KVM's steal time on `x86_64`; on `aarch64` the paravirtual
//! time of SMCCC is Known debt); the split is the same.
//!
//! Attack: none, arithmetic on counters the CPU and the hypervisor give
//!
//! Size: at most 26 code lines

/// The time since the last tick and the stolen time not yet set against a tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Split {
    /// The CPU's own part of the `elapsed` time: busy or idle as the tick finds it.
    pub own: u64,
    /// Stolen time to set against the next tick, at most one `elapsed`: a hypervisor reports
    /// stolen time when it lets the CPU run again, which can be after the tick it belongs to.
    pub carried: u64,
}

/// Sets `stolen`, the time stolen since the last tick and what was carried, against the
/// `elapsed` time since the last tick of a CPU the tick finds busy, or not when it finds it
/// `idle`; all in the same unit.
#[must_use]
pub fn split(elapsed: u64, stolen: u64, idle: bool) -> Split {
    if idle {
        return Split {
            own: elapsed,
            carried: 0,
        };
    }
    let set = stolen.min(elapsed);
    Split {
        own: elapsed.saturating_sub(set),
        carried: stolen.saturating_sub(set).min(elapsed),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stolen_time_is_not_the_cpus_own() {
        assert_eq!(
            split(10, 0, false),
            Split {
                own: 10,
                carried: 0
            }
        );
        assert_eq!(split(10, 8, false), Split { own: 2, carried: 0 });
        assert_eq!(split(10, 10, false), Split { own: 0, carried: 0 });
    }

    #[test]
    fn stolen_time_reported_late_moves_to_the_next_tick_and_no_further() {
        assert_eq!(split(10, 14, false), Split { own: 0, carried: 4 });
        assert_eq!(
            split(10, 400, false),
            Split {
                own: 0,
                carried: 10
            }
        );
        assert_eq!(split(0, 5, false), Split { own: 0, carried: 0 });
        assert_eq!(
            split(u64::MAX, u64::MAX, false),
            Split { own: 0, carried: 0 }
        );
    }

    #[test]
    fn stolen_time_carried_is_set_against_the_next_busy_tick() {
        let first = split(10, 14, false);
        let second = split(10, first.carried + 3, false);
        assert_eq!(second, Split { own: 3, carried: 0 });
    }

    #[test]
    fn an_idle_cpu_keeps_its_time_idle_whatever_was_stolen() {
        assert_eq!(
            split(10, 8, true),
            Split {
                own: 10,
                carried: 0
            }
        );
        assert_eq!(
            split(10, 400, true),
            Split {
                own: 10,
                carried: 0
            }
        );
    }
}
