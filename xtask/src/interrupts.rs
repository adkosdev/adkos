//! The interrupts of the guest's first CPU as QEMU's monitor prints them.

use crate::Result;

pub const ASK: &str = "info lapic";

/// Whether the CPU took an interrupt that it has not ended, by its line of
/// `printed`. In user mode that is one KVM still has to deliver, since the
/// kernel ends every interrupt before it returns there.
pub fn being_served(printed: &str) -> Result<bool> {
    let vectors = printed
        .lines()
        .find_map(|line| line.trim_start().strip_prefix("ISR"))
        .ok_or_else(|| format!("no interrupts in service in {printed:?}"))?;
    Ok(vectors.trim() != "(none)")
}

#[cfg(test)]
mod tests {
    use super::being_served;

    #[test]
    fn tells_an_interrupt_in_service_from_one_that_waits() {
        let printed = |served: &str| {
            format!(
                "dumping local APIC state for CPU 0 \r\n\r\nESR\t 0x00000000\r\nISR\t {served}\r\nIRR\t 236 \r\n"
            )
        };
        assert!(!being_served(&printed("(none)")).unwrap());
        assert!(being_served(&printed("32 ")).unwrap());
        assert!(being_served(&printed("32 48(level) ")).unwrap());
        assert!(being_served("local apic state not available\r\n").is_err());
    }
}
