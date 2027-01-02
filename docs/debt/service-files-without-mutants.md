# Service files without mutants

Mutants: `exclude_globs` in `.cargo/mutants.toml` leaves out nine files of `user/src` beside the programs (`block.rs`, `block_queue.rs`, `dma_memory.rs`, `handles.rs`, `headers.rs`, `lent_files.rs`, `measure.rs`, `tpm.rs` and `virtio.rs`). Most of their mutants survive the host tests, as the files are mostly system calls and device registers, which only the boot scenarios run.

- Class: Minor
- Why: A pull request that touches them would fail for mutants that no host test can catch; the boot scenarios run the code, and nothing measures what they would miss
- Stage: 2 (COB-2 and COB-3: each leaves the list when its logic has host tests)
