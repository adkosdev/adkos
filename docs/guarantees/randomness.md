# Randomness

Part of the [guarantees](../guarantees.md).

- The kernel's generator hands out nothing until a CPU generator delivered
  or jitter alone is credited with 256 bits, and never repeats:
  `kernel/src/random.rs::a_cpu_generator_seeds_at_once_and_output_never_repeats`,
  `kernel/src/random.rs::jitter_alone_seeds_only_once_credited_with_256_bits`,
  `kernel/src/random.rs::a_stuck_counter_never_yields_output`,
  `kernel/src/random.rs::known_cpu_words_never_expose_a_partial_jitter_batch`,
  `kernel/src/process/tests.rs::entropy_blocks_without_a_strong_source`.
- Every source changes the output, so no single one is trusted:
  `kernel/src/random.rs::every_source_changes_the_output`,
  `kernel/src/random.rs::keystream_matches_rfc_8439`.
- The random bytes the loader draws from the TPM or the firmware change what
  the kernel's pools hand out, and never stand for a source of the CPU:
  `kernel/src/random.rs::mixed_bytes_change_the_first_output_but_never_seed`,
  `kernel/src/random.rs::a_pool_passes_on_what_was_mixed_into_it_once_seeded`,
  `libs/bootinfo/src/lib.rs::tpm_random_takes_only_a_whole_successful_answer`,
  `scenario keeps_users_encrypted_with_a_tpm`.
- `users` mixes the TPM's `GetRandom` into every byte of the secrets it
  draws, and refuses an answer of another length:
  `libs/tpm/src/tests.rs::tpm_randomness_is_mixed_into_every_byte_in_chunks`,
  `libs/tpm/src/tests.rs::a_tpm_answer_of_another_length_or_with_more_after_it_is_refused`.
