# Limits without extreme tests

Limits without extreme tests: the rows of [limits](../limits.md) marked `Not tested yet` have no test at ten times the limit or at a type's largest value, so a piece may not fail cleanly far over its limit (hang, grow without bound or affect other processes).

- Class: Minor
- Why: A flood far over a limit could find a hang or unbounded growth that a test at the limit does not show
- Stage: Kernel, channels and quotas first, then the rest of [limits](../limits.md) as each piece is touched; `cargo xtask limits --since` lets no change add one
