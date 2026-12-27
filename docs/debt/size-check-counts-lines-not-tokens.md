# Size check counts lines, not tokens

`cargo xtask size` counts lines, not Rust tokens.

- Class: Minor
- Why: A literal or a pointer type can skew a count; none does today
- Stage: Kept while it counts right; a tokenizer would cost more code than the check
