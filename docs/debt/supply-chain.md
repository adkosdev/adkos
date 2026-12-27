# Supply chain

Supply chain: crates fetched from crates.io (as the 2026 `arrayref` compromise showed); `cargo vet` still exempts some crates from an audit. Each is one `[[exemptions.<crate>]]` entry in `supply-chain/config.toml` (and in those of `fuzz/` and `loom/`): most of the main ones are cryptographic crates that ship in every image and their dependencies, with no audit yet. The criteria of an entry is `safe-to-deploy` for a crate that goes into an image or builds one and `safe-to-run` for a host tool of the main workspace; `fuzz/` and `loom/` ask `safe-to-deploy` of all their crates. A crate or version without an audit adds its own entry there, never a name to this row. `cargo xtask ci-fast` compiles and tests with no network ([building offline](../dependencies.md#building-offline)), but the public API check, which resolves the newest compatible crate versions, the KASAN, Miri and Kani jobs of `ci-full`, and the `nightly` and `dependencies` workflows still compile with the network.

- Class: Minor
- Why: The only crates compiled into an image are those of [audited code](../dependencies.md), whose core is proved; the host tools run on the build host, where a hostile one could still change what is built; `cargo deny` checks sources and advisories, and any new crate or version needs an audit or a stated exemption
- Stage: 2 (item 11), before the first release is signed
