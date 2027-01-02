//! I/O ports, the PC's oldest way to reach a device, stay where a reviewer can
//! see each one in the kernel, the loader and the libraries. Only
//! `core/src/arch/x86_64/port.rs` and the loader's `boot/src/x86_64/port.rs`,
//! which reads the PM timer the FADT names, hold the `in` and `out`
//! instructions, and
//! any other Rust file that opens a port with `Port::new`, or with
//! `Port::of_firmware` one the FADT names, says how many times
//! and why in a `//! Ports (<count>):` line, so that a new fixed legacy port
//! (the PIT, the PCI configuration ports, COM1) changes that line in the diff:
//! each port must come from a firmware table, a grant, or a reason a reviewer
//! accepts. Ports granted to programs are reviewed with the grants.

use crate::Result;

/// The files that may hold port instructions: the kernel's and the loader's.
const INSTRUCTIONS: &[&str] = &["core/src/arch/x86_64/port.rs", "boot/src/x86_64/port.rs"];
/// This check, whose tests spell out what it looks for.
const ITSELF: &str = "xtask/src/ports.rs";
const OPENS_A_PORT: &[&str] = &["Port::new(", "Port::of_firmware("];
const REASON: &str = "//! Ports (";
/// String instructions, which reach a port whatever their operands.
const STRING_INSTRUCTIONS: &[&str] = &[
    "ins", "insb", "insw", "insd", "outs", "outsb", "outsw", "outsd",
];
/// The accumulator registers `in` reads a port into.
const ACCUMULATORS: &[&str] = &["al", "ax", "eax"];

/// Fails with each Rust file of `texts`, pairs of path and contents, that
/// holds a port instruction outside [`INSTRUCTIONS`], renames `Port`, or opens
/// a port a number of times its `//! Ports` line does not give.
pub fn check(texts: &[(String, String)]) -> Result {
    let found: Vec<String> = texts
        .iter()
        .filter(|(path, _)| {
            is_rust(path) && path != ITSELF && !INSTRUCTIONS.contains(&path.as_str())
        })
        .filter_map(|(path, text)| problem(text).map(|problem| format!("{path}: {problem}")))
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

fn problem(text: &str) -> Option<String> {
    let code: Vec<&str> = text
        .lines()
        .map(str::trim_start)
        .filter(|line| !line.starts_with("//"))
        .collect();
    if code.iter().any(|line| has_port_instruction(line)) {
        return Some(format!(
            "port instructions belong in {}",
            INSTRUCTIONS.join(" or ")
        ));
    }
    if code.iter().any(|line| line.contains("Port as ")) {
        return Some("renames `Port`, which hides where ports are opened".to_owned());
    }
    let opened = code
        .iter()
        .flat_map(|line| OPENS_A_PORT.iter().map(|opens| line.matches(opens).count()))
        .sum::<usize>();
    let declared = declared(text);
    match declared {
        _ if opened == 0 => None,
        Some(count) if count == opened => None,
        Some(count) => Some(format!(
            "opens a port {opened} times, but its `//! Ports ({count}):` line says otherwise"
        )),
        None => Some("opens a port but has no `//! Ports (<count>): <why>` line".to_owned()),
    }
}

/// The count of a `//! Ports (<count>): <why>` line with a reason.
fn declared(text: &str) -> Option<usize> {
    text.lines().find_map(|line| {
        let rest = line.trim_start().strip_prefix(REASON)?;
        let (count, why) = rest.split_once("):")?;
        (!why.trim().is_empty()).then(|| count.trim().parse().ok())?
    })
}

/// Whether a string literal on `line` starts with a port instruction: a
/// string instruction, `in` into an accumulator, or `out` to `dx` or an
/// immediate port, after an optional `rep`.
fn has_port_instruction(line: &str) -> bool {
    line.split('"').skip(1).step_by(2).any(|literal| {
        literal.split(['\n', ';']).any(|statement| {
            let mut words = statement
                .split([' ', ',', '\t'])
                .filter(|word| !word.is_empty())
                .skip_while(|&word| word == "rep");
            let (Some(mnemonic), operand) = (words.next(), words.next()) else {
                return false;
            };
            let operand = operand.unwrap_or_default();
            STRING_INSTRUCTIONS.contains(&mnemonic)
                || mnemonic == "in" && ACCUMULATORS.contains(&operand)
                || mnemonic == "out"
                    && (operand == "dx" || operand.starts_with(|c: char| c.is_ascii_digit()))
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn checked(path: &str, text: &str) -> Result {
        check(&[(path.to_owned(), text.to_owned())])
    }

    #[test]
    fn port_instructions_stay_in_their_file() {
        let forms = [
            r#"asm!("out dx, al", in("dx") port, in("al") value);"#,
            r#"asm!("out dx, al", in("edx") port, in("al") value);"#,
            r#"asm!("in eax, dx", inout("dx") port => _, out("eax") v);"#,
            r#"asm!("out 0x43, al", in("al") value);"#,
            r#"asm!("in al, 0x60", out("al") value);"#,
            r#"global_asm!("rep outsb");"#,
            r#"asm!("mov dx, 0xcf8", "out dx, eax", in("eax") a);"#,
        ];
        for form in forms {
            for file in INSTRUCTIONS {
                assert!(checked(file, form).is_ok(), "{form}");
            }
            assert!(checked("boot/src/x86_64.rs", form).is_err(), "{form}");
        }
    }

    #[test]
    fn words_that_only_look_like_instructions_pass() {
        let text = r#"writeln!(out, "in the boot log, out of {count}")?; let s = "outside";"#;
        assert!(checked("kernel/src/lib.rs", text).is_ok());
    }

    #[test]
    fn a_file_that_opens_ports_says_how_often_and_why() {
        let opens = "let port = unsafe { Port::new(0xcf8) };";
        let named = "let port = Port::of_firmware(timer.port);";
        assert!(checked("core/src/apic.rs", named).is_err());
        assert!(checked("core/src/pci.rs", opens).is_err());
        for line in [
            "//! Ports (1):",
            "//! Ports (2): the FADT's timer.",
            "//! Ports (x): the FADT's timer.",
        ] {
            assert!(
                checked("core/src/pci.rs", &format!("{line}\n{opens}")).is_err(),
                "{line}"
            );
        }
        let explained = format!("//! Ports (1): the FADT's timer.\n{opens}");
        assert!(checked("core/src/pci.rs", &explained).is_ok());
    }

    #[test]
    fn renaming_port_is_refused() {
        assert!(checked("core/src/a.rs", "use super::port::Port as P;").is_err());
    }

    #[test]
    fn mentions_in_comments_and_other_files_pass() {
        assert!(checked("core/src/a.rs", "// Port::new(0x61) is gone").is_ok());
        assert!(checked("docs/boot.md", "Port::new(0x3f8)").is_ok());
        assert!(checked(ITSELF, r#""out dx, al" Port::new("#).is_ok());
    }
}
