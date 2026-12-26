//! The kernel never jumps through a compiler jump table: a `match` on a
//! number a program chose, such as the system call number, compiled to a
//! table lets that program pick the target of an indirect jump in the kernel
//! and steer the CPU's indirect branch predictor (Training Solo).
//! `.cargo/config.toml` builds the kernel with `-C jump-tables=no`, and this
//! check reads the kernel's machine code after every xtask build of it to fail
//! if a table comes back.
//!
//! Only [`PRECOMPILED`] functions of `core` may keep a table: the toolchain
//! ships them built with tables, and the kernel formats no program's text
//! with them. The check reads the `x86_64` AT&T form that GNU and LLVM
//! objdump print. The `AArch64` kernel is built with `-C jump-tables=no` too,
//! but not checked yet (Known debt): it has no system calls to steer.

use std::path::Path;
use std::process::Command;

use crate::Result;

/// The functions of the precompiled `core` that keep a jump table.
const PRECOMPILED: &[&str] = &[
    "<char>::escape_debug_ext",
    "<core::fmt::Formatter>::pad",
    "<core::fmt::Formatter>::pad_integral",
    "core::panicking::assert_failed_inner",
];
/// How many instructions after the table load the jump may come.
const WINDOW: usize = 8;

/// Fails if a function of the kernel at `kernel` jumps through a table.
pub fn check(kernel: &Path) -> Result {
    let output = Command::new("objdump")
        .args(["--disassemble", "--no-show-raw-insn", "--demangle"])
        .arg(kernel)
        .output()
        .map_err(|error| {
            format!("objdump (from binutils) checks the kernel for jump tables: {error}")
        })?;
    if !output.status.success() {
        return Err(format!("objdump failed on {}", kernel.display()).into());
    }
    let functions = with_tables(&String::from_utf8_lossy(&output.stdout))?;
    if functions.is_empty() {
        return Ok(());
    }
    Err(format!(
        "the kernel jumps through a table in {}; keep `-C jump-tables=no` in .cargo/config.toml",
        functions.join(", ")
    )
    .into())
}

/// One line of the disassembly.
enum Line<'a> {
    Function(&'a str),
    Instruction(String),
    Other,
}

/// The functions in `disassembly` that jump through a table, except the
/// [`PRECOMPILED`] ones. Fails when it reads no kernel code at all, so an
/// output it cannot parse never passes.
fn with_tables(disassembly: &str) -> Result<Vec<String>> {
    let lines: Vec<Line<'_>> = disassembly.lines().map(parse).collect();
    let read_kernel = lines
        .iter()
        .any(|line| matches!(line, Line::Function(name) if name.starts_with("adkos_core::")));
    let read_code = lines
        .iter()
        .any(|line| matches!(line, Line::Instruction(_)));
    if !read_kernel || !read_code {
        return Err("could not read the kernel's machine code from objdump".into());
    }
    let mut found: Vec<String> = Vec::new();
    let mut function = "";
    for (index, line) in lines.iter().enumerate() {
        match line {
            Line::Function(name) => function = name,
            Line::Instruction(instruction) => {
                let following = lines.get(index.saturating_add(1)..).unwrap_or_default();
                let table = jumps_through_memory(instruction)
                    || adds_a_table_entry_to_its_table(instruction, following);
                let new = !found.iter().any(|known| known == function);
                if table && new && !PRECOMPILED.contains(&function) {
                    found.push(function.to_string());
                }
            }
            Line::Other => {}
        }
    }
    Ok(found)
}

/// Reads a function header (`address <name>:`) or an instruction
/// (`address: instruction`), with its spacing, size suffixes and `notrack`
/// prefix made the same for GNU and LLVM objdump.
fn parse(line: &str) -> Line<'_> {
    if let Some((_, name)) = line
        .strip_suffix(">:")
        .and_then(|line| line.split_once(" <"))
    {
        return Line::Function(name);
    }
    let Some((_, instruction)) = line.split_once(':') else {
        return Line::Other;
    };
    let words: Vec<&str> = instruction
        .split_whitespace()
        .skip_while(|word| *word == "notrack")
        .collect();
    let Some((mnemonic, operands)) = words.split_first() else {
        return Line::Other;
    };
    let mnemonic = match *mnemonic {
        "addq" => "add",
        "jmpq" => "jmp",
        other => other,
    };
    Line::Instruction(format!("{mnemonic} {}", operands.concat()))
}

/// `jmp *table(,index,8)` and its forms: a jump to an absolute address read
/// from a table.
fn jumps_through_memory(instruction: &str) -> bool {
    indirect_target(instruction).is_some_and(|target| target.contains(",8)"))
}

/// `movslq (table,index,4),entry`, then within [`WINDOW`] instructions of the
/// same function an `add` of `table` and `entry`: the address of a branch in
/// a table of offsets. The jump to it may come much later, after spills.
fn adds_a_table_entry_to_its_table(instruction: &str, following: &[Line<'_>]) -> bool {
    let Some(operands) = instruction.strip_prefix("movslq ") else {
        return false;
    };
    let Some((source, entry)) = operands.rsplit_once(',') else {
        return false;
    };
    let Some((table, _)) = source
        .strip_prefix('(')
        .and_then(|source| source.strip_suffix(",4)"))
        .and_then(|registers| registers.split_once(','))
    else {
        return false;
    };
    let sums = [
        format!("add {table},{entry}"),
        format!("add {entry},{table}"),
    ];
    following
        .iter()
        .take(WINDOW)
        .map_while(|line| match line {
            Line::Instruction(next) => Some(next),
            _ => None,
        })
        .any(|next| sums.contains(next))
}

/// The operand of an indirect `jmp`; [`parse`] drops a `notrack` prefix.
fn indirect_target(instruction: &str) -> Option<&str> {
    instruction
        .strip_prefix("jmp ")
        .filter(|operand| operand.starts_with('*'))
}

#[cfg(test)]
mod tests {
    use super::with_tables;

    const SYSTEM_CALL: &str = "\
ffffffff8002a210 <adkos_core::start>:
ffffffff8002a214:\tret
ffffffff800407f0 <adkos_core::user::dispatch>:
ffffffff80011a28:\tlea    0x1(%rip),%rsi
ffffffff80011a2c:\tmovslq (%rsi,%rax,4),%rax
ffffffff80011a30:\tadd    %rsi,%rax
ffffffff80011a33:\tjmp    *%rax
";

    fn found(disassembly: &str) -> Vec<String> {
        with_tables(disassembly).unwrap()
    }

    #[test]
    fn a_match_compiled_to_a_table_in_the_kernel_is_found() {
        assert_eq!(found(SYSTEM_CALL), ["adkos_core::user::dispatch"]);
        let spilled = SYSTEM_CALL.replace(
            "\tadd    %rsi,%rax",
            "\ttest   %sil,%sil\nffffffff80011a2f:\tmov    %rdx,0x8(%rsp)\nffffffff80011a30:\tadd    %rsi,%rax",
        );
        assert_eq!(found(&spilled), ["adkos_core::user::dispatch"]);
        let swapped = SYSTEM_CALL.replace("add    %rsi,%rax", "add    %rax,%rsi");
        assert_eq!(found(&swapped), ["adkos_core::user::dispatch"]);
        let absolute = SYSTEM_CALL
            .replace("movslq (%rsi,%rax,4),%rax", "nop")
            .replace("add    %rsi,%rax", "nop")
            .replace("jmp    *%rax", "notrack jmp *-0x7ff(,%rax,8)");
        assert_eq!(found(&absolute), ["adkos_core::user::dispatch"]);
    }

    #[test]
    fn llvm_objdump_output_reads_the_same() {
        let llvm = "\
ffffffff800407f0 <adkos_core::user::dispatch>:
ffffffff80011a2c:      \tmovslq\t(%rsi,%rax,4), %rax
ffffffff80011a30:      \taddq\t%rsi, %rax
ffffffff80011a33:      \tjmpq\t*%rax
";
        assert_eq!(found(llvm), ["adkos_core::user::dispatch"]);
    }

    #[test]
    fn only_the_precompiled_core_tables_and_other_indirect_jumps_pass() {
        let core = SYSTEM_CALL.replace("adkos_core::user::dispatch", "<core::fmt::Formatter>::pad");
        assert!(found(&core).is_empty());
        let dependency = SYSTEM_CALL.replace("adkos_core::user::dispatch", "libcrux::sign");
        assert_eq!(found(&dependency), ["libcrux::sign"]);
        let tail_call = SYSTEM_CALL.replace("movslq (%rsi,%rax,4),%rax", "mov    (%rdi),%rax");
        assert!(found(&tail_call).is_empty());
        let other_base = SYSTEM_CALL.replace("add    %rsi,%rax", "add    %rdx,%rax");
        assert!(found(&other_base).is_empty());
    }

    #[test]
    fn output_without_kernel_code_fails() {
        assert!(with_tables("").is_err());
        assert!(with_tables("garbage\n").is_err());
        assert!(with_tables("ffffffff800407f0 <adkos_core::start>:\n").is_err());
    }
}
