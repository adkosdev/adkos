# Fail-open check

Fail-open check: `cargo xtask fail-open` knows a missing value by how the code spells it, so it misses `x.is_none() || ..`, `matches!(x, None)`, a `true` after an `if let Some(..)` that returned, a missing value of a type other than `Option` and `Result`, code inside `macro_rules!`, and forms other than `is_none_or` inside a macro whose arguments are not expressions or statements.

- Class: Minor
- Why: A new fail-open written in one of those forms reaches review without the check flagging it; the review checklist still asks for it
- Stage: When one of them hides a real fail-open
