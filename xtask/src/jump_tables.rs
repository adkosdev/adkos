//! The kernel never jumps through a table indexed by a value: a `match` on a
//! number a program chose, such as the system call number, compiled to a
//! jump table lets that program steer the CPU's indirect branch predictor
//! from the kernel (Training Solo). `.cargo/config.toml` builds the kernel
//! with `-C jump-tables=no`, and this check reads the kernel's machine code
//! after every build to fail if a table comes back.
//!
//! Only adkos code is checked: the precompiled `core` keeps a few tables in
//! its formatting code, which no program's value indexes. The check knows the
//! `x86_64` form; the aarch64 one (`adr`, `ldrsw`, `add`, `br`) joins it with the
//! aarch64 kernel.

use std::path::Path;
use std::process::Command;

use crate::Result;

/// Fails if a function of the kernel at `kernel` jumps through a table.
pub fn check(kernel: &Path) -> Result {
    let output = Command::new("objdump")
        .args(["--disassemble", "--no-show-raw-insn", "--demangle"])
        .arg(kernel)
        .output()
        .map_err(|error| format!("objdump, which checks the kernel for jump tables: {error}"))?;
    if !output.status.success() {
        return Err(format!("objdump failed on {}", kernel.display()).into());
    }
    let functions = with_tables(&String::from_utf8_lossy(&output.stdout));
    if functions.is_empty() {
        return Ok(());
    }
    Err(format!(
        "the kernel jumps through a table in {}; keep `-C jump-tables=no` in .cargo/config.toml",
        functions.join(", ")
    )
    .into())
}

/// The adkos functions in `disassembly` that load an offset from a table,
/// add the table's address and jump to the sum.
fn with_tables(disassembly: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut function = "";
    let lines: Vec<&str> = disassembly.lines().map(instruction).collect();
    for (index, line) in disassembly.lines().enumerate() {
        if let Some(name) = line
            .strip_suffix(">:")
            .and_then(|line| line.split_once(" <"))
        {
            function = name.1;
            continue;
        }
        let jumps = lines
            .get(index..index.saturating_add(3))
            .is_some_and(|window| is_table_jump(window[0], window[1], window[2]));
        if jumps && function.contains("adkos") && !found.iter().any(|name| name == function) {
            found.push(function.to_string());
        }
    }
    found
}

/// The instruction of an objdump line, without its address.
fn instruction(line: &str) -> &str {
    line.split_once(":\t")
        .map_or("", |(_, instruction)| instruction.trim())
}

/// `movslq (table,index,4),target`, `add table,target`, `jmp *target`.
fn is_table_jump(load: &str, add: &str, jump: &str) -> bool {
    let Some(operands) = load.strip_prefix("movslq ") else {
        return false;
    };
    let Some((source, target)) = operands.trim().rsplit_once(',') else {
        return false;
    };
    let Some(table) = source
        .strip_prefix('(')
        .and_then(|source| source.strip_suffix(",4)"))
        .and_then(|registers| registers.split_once(','))
        .map(|(table, _)| table)
    else {
        return false;
    };
    let added = add
        .strip_prefix("add ")
        .is_some_and(|operands| operands.trim() == format!("{table},{target}"));
    let jumped = jump
        .strip_prefix("jmp ")
        .is_some_and(|operand| operand.trim() == format!("*{target}"));
    added && jumped
}

#[cfg(test)]
mod tests {
    use super::with_tables;

    const SYSTEM_CALL: &str = "\
ffffffff800407f0 <adkos_core::user::dispatch>:
ffffffff80011a28:\tlea    0x1(%rip),%rsi
ffffffff80011a2c:\tmovslq (%rsi,%rax,4),%rax
ffffffff80011a30:\tadd    %rsi,%rax
ffffffff80011a33:\tjmp    *%rax
";

    #[test]
    fn a_match_compiled_to_a_table_in_the_kernel_is_found() {
        assert_eq!(with_tables(SYSTEM_CALL), ["adkos_core::user::dispatch"]);
        let twice = format!(
            "{SYSTEM_CALL}{}",
            SYSTEM_CALL.lines().skip(1).collect::<Vec<_>>().join("\n")
        );
        assert_eq!(with_tables(&twice).len(), 1);
    }

    #[test]
    fn tables_in_precompiled_core_and_other_indirect_jumps_pass() {
        let core = SYSTEM_CALL.replace("adkos_core::user::dispatch", "<core::fmt::Formatter>::pad");
        assert!(with_tables(&core).is_empty());
        let call_through_a_pointer =
            SYSTEM_CALL.replace("movslq (%rsi,%rax,4),%rax", "mov    (%rdi),%rax");
        assert!(with_tables(&call_through_a_pointer).is_empty());
        let other_target = SYSTEM_CALL.replace("jmp    *%rax", "jmp    *%rcx");
        assert!(with_tables(&other_target).is_empty());
        let other_table = SYSTEM_CALL.replace("add    %rsi,%rax", "add    %rdx,%rax");
        assert!(with_tables(&other_table).is_empty());
    }
}
