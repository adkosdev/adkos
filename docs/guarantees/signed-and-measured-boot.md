# Signed and measured boot

Part of the [guarantees](../guarantees.md).

- The loader runs only images whose hybrid signature verifies, and both
  halves must verify:
  `libs/sign/src/tests.rs::either_broken_half_rejects_the_signature`,
  `libs/sign/src/tests.rs::hybrid_keys_and_signatures_interoperate`,
  `xtask/src/scenarios.rs::loads_kernel`, `scenario rejects_tampered_initrd`,
  `scenario rejects_truncated_kernel`, `scenario rejects_kernel_that_is_not_elf`.
- The root key adds SLH-DSA, and its key list carries purposes and
  revocations:
  `libs/sign/src/tests.rs::root_signatures_need_all_three_algorithms`,
  `libs/keys/src/tests.rs::only_lists_signed_by_the_root_are_accepted`,
  `libs/keys/src/tests.rs::lists_without_a_whole_root_signature_are_refused`,
  `libs/keys/src/tests.rs::keys_have_purposes_and_revoked_keys_never_count`,
  `libs/keys/src/proofs.rs::key_lists_from_disk_never_overrun`,
  `scenario rotates_and_revokes_signing_keys`.
- Once the loader's signature and version checks have answered, a glitch
  that skips a branch or flips a bit does not let an unsigned or rolled-back
  key list or image through: each verdict is a value built by two branches
  and compared twice, and the loader checks a tally of them (a fault inside
  a verification is Known debt):
  `libs/keys/src/tests.rs::a_verdict_is_accepted_only_when_both_branches_took_a_pass`,
  `libs/keys/src/tests.rs::a_flipped_bit_of_an_accepted_verdict_is_not_accepted`,
  `libs/keys/src/tests.rs::the_tally_needs_every_check_to_have_run_and_accepted`,
  `libs/keys/src/tests.rs::a_hardened_list_check_agrees_with_the_plain_one`,
  `scenario rotates_and_revokes_signing_keys`.
- No version below the highest security floor seen boots, and the release
  index is written only with the machine's writer key (a raise that keeps
  failing leaves the index at the held values, and another system can
  define or delete it, which stops the boot or asks for the recovery code
  but opens nothing; see [Known debt](../debt.md#known-debt)):
  `libs/keys/src/tests.rs::raise_records_only_newer_values_and_fails_when_it_cannot`,
  `libs/tpm/src/tests.rs::the_release_index_is_written_only_with_the_writer_key`,
  `libs/tpm/src/tests.rs::the_release_index_is_read_and_measured_as_the_loader_does`,
  `scenario enforces_the_base_security_floor`,
  `xtask/src/scenarios.rs::raises_the_release_index`.
- A raise of the release index cut short after the raised header is stored
  needs no recovery code, and once the index is raised the seal opens under
  the raised values alone, and is sealed to them alone on the next boot:
  `libs/tpm/src/tests.rs::a_raise_seals_to_either_the_held_or_the_raised_values`,
  `libs/tpm/src/tests.rs::policy_or_matches_the_specification`,
  `libs/tpm/src/tests.rs::a_seal_during_a_raise_records_both_branches`,
  `xtask/src/scenarios.rs::opens_after_a_cut_raise`.
- The release index's writer is kept as a persistent TPM object, checked
  by the name its public area hashes to before each use and persisted only
  as the writer the release index names, so a header whose
  writer blob does not load, as a compromised `files` could store, no
  longer stops a raise; with the object evicted too, the raise fails, the
  index keeps its values, and on every such boot the machine secret is
  withheld, so no account opens under values the TPM does not hold:
  `libs/tpm/src/tests.rs::the_writer_is_persisted_and_evicted_at_its_own_handle`,
  `libs/tpm/src/tests.rs::a_persistent_writer_is_taken_only_by_the_name_its_public_area_hashes_to`,
  `libs/tpm/src/tests.rs::the_release_index_is_written_only_by_its_own_writer`,
  `scenario raises_the_release_index_with_the_persistent_tpm_key`.
- Programs are signed too, and an unsigned one is refused:
  `xtask/src/scenarios.rs::runs_programs`,
  `kernel/src/process/tests.rs::signed_programs_load_and_others_are_refused_and_audited`.
- The key list version and the security floor seen are kept across boots,
  so an older list or release is refused later:
  `scenario rotates_and_revokes_signing_keys`,
  `scenario enforces_the_base_security_floor`.
- The loader measures its root key and the release index into the TPM:
  `scenario keeps_users_encrypted_with_a_tpm`.

- Planned: the seal also covers the firmware's PCRs 0 and 2 through signed
  policies, so a firmware update keeps it, a row of
  [Known debt](../debt.md#known-debt).
