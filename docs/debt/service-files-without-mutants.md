# Service files without mutants

Mutants: `.cargo/mutants.toml` leaves out the system calls and device registers of `user/src`, which only the boot scenarios run: the files `dma_memory.rs`, `handles.rs`, `headers.rs`, `lent_files.rs` and `lent_sockets.rs` whole (`exclude_globs`), and the functions of `block.rs`, `block_queue.rs`, `driver.rs`, `measure.rs`, `network_card.rs`, `network_client.rs`, `tpm.rs` and `virtio.rs` that make them (`exclude_re`).

- Class: Minor
- Why: A pull request that touches them would fail for mutants that no host test can catch; the boot scenarios run the code, and nothing measures what they would miss
- Stage: 2 (COB-2 and COB-3: each leaves the list when its logic has host tests)
