# Volume requests not fuzzed

`users` answers the `volume` requests of `files` (`user/src/volume_desk.rs` and `user/src/volume_desk/settling.rs`), and no fuzz target sends it any: only tests do, with a model of the disk, the TPM and the machine that a fuzz target would need too. `cargo xtask attack-map` accepts only these two files without one.

- Class: Minor
- Why: Only `files` holds that channel, no program or person reaches it, and the disk headers it carries are fuzzed on their own (`fuzz volume_header`)
- Stage: 2 (with the move of the test model of the disk and the TPM to where a fuzz target can use it)
