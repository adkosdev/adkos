//! I/O ports, the PC's oldest way to reach a device, stay where a reviewer can
//! see each one. Only `core/src/arch/x86_64/port.rs` holds the `in` and `out`
//! instructions, and any other Rust file that opens a port with `Port::new`
//! says why in a `//! Ports:` line, so that a fixed legacy port (the PIT, the
//! PCI configuration ports, COM1) cannot come back unnoticed: each port must
//! come from a firmware table, a grant, or a reason a reviewer accepts.

use crate::Result;

/// The one file that may hold port instructions.
const INSTRUCTIONS: &str = "core/src/arch/x86_64/port.rs";
/// What a port instruction looks like in `asm!`: its port is always in `dx`.
const PORT_OPERAND: &str = "in(\"dx\")";
const OPENS_A_PORT: &str = "Port::new(";
const REASON: &str = "//! Ports:";

/// Fails with each Rust file of `texts`, pairs of path and contents, that
/// holds a port instruction outside [`INSTRUCTIONS`], or opens a port without
/// saying why.
pub fn check(texts: &[(String, String)]) -> Result {
    let found: Vec<String> = texts
        .iter()
        .filter(|(path, _)| is_rust(path) && !path.starts_with("xtask/"))
        .filter_map(|(path, text)| problem(path, text).map(|problem| format!("{path}: {problem}")))
        .collect();
    if found.is_empty() {
        Ok(())
    } else {
        Err(format!("I/O ports used without review:\n{}", found.join("\n")).into())
    }
}

fn is_rust(path: &str) -> bool {
    std::path::Path::new(path)
        .extension()
        .is_some_and(|extension| extension == "rs")
}

fn problem(path: &str, text: &str) -> Option<&'static str> {
    if path == INSTRUCTIONS {
        return None;
    }
    if text.contains(PORT_OPERAND) {
        return Some("port instructions belong in core/src/arch/x86_64/port.rs");
    }
    let opens = text.lines().any(|line| {
        let code = line.trim_start();
        !code.starts_with("//") && code.contains(OPENS_A_PORT)
    });
    let explained = text.lines().any(|line| {
        line.trim_start()
            .strip_prefix(REASON)
            .is_some_and(|why| !why.trim().is_empty())
    });
    (opens && !explained).then_some("opens a port with `Port::new` but has no `//! Ports:` line")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(path: &str, text: &str) -> Vec<(String, String)> {
        vec![(path.to_owned(), text.to_owned())]
    }

    #[test]
    fn port_instructions_stay_in_their_file() {
        let asm = "asm!(\"out dx, al\", in(\"dx\") port, in(\"al\") value);";
        assert!(check(&texts(INSTRUCTIONS, asm)).is_ok());
        assert!(check(&texts("boot/src/x86_64.rs", asm)).is_err());
    }

    #[test]
    fn a_file_that_opens_a_port_says_why() {
        let opens = "let port = unsafe { Port::new(0xcf8) };";
        assert!(check(&texts("core/src/pci.rs", opens)).is_err());
        let empty = format!("{REASON}\n{opens}");
        assert!(check(&texts("core/src/pci.rs", &empty)).is_err());
        let explained = format!("{REASON} the FADT's timer port.\n{opens}");
        assert!(check(&texts("core/src/pci.rs", &explained)).is_ok());
    }

    #[test]
    fn mentions_in_comments_and_other_files_pass() {
        assert!(check(&texts("core/src/a.rs", "// Port::new(0x61) is gone")).is_ok());
        assert!(check(&texts("docs/boot.md", "Port::new(0x3f8)")).is_ok());
        assert!(check(&texts("xtask/src/ports.rs", "in(\"dx\") Port::new(")).is_ok());
    }
}
