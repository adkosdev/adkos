# Unsafe outside the allowed places

`unsafe` outside the three allowed places (24 blocks).

- Class: Minor
- Why: Each has a `// SAFETY:` comment and Miri runs the tests of those Miri can reach; no known bug; `cargo xtask unsafe` enforces three rules that keep the runtime's safe API from handing them a length or address they trust
- Stage: 2 (item 13)
