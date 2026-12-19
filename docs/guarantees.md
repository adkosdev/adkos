# Guarantees and their tests

Part of the [foundations](FOUNDATIONS.md). Every bullet of the
[security model](FOUNDATIONS.md#security-model) links to one entry here, and
each entry lists its claims with the tests that show them. `cargo xtask
guarantees`, part of `ci-fast`, fails when a bullet links to no entry, an
entry is linked from no bullet, a test named here does not exist, or a claim
names no test without saying why.

A test is named in one of three ways:

- `path::function`: a host unit test (`#[test]`, property tests included) or
  a Kani proof (`#[kani::proof]`) in that file, or a check function of
  `xtask/src/scenarios.rs` that a boot scenario runs;
- `scenario name`: a boot scenario in QEMU, from `xtask/src/scenarios.rs`;
- `fuzz name`: a fuzz target in `fuzz/fuzz_targets/`.

A claim with no test starts with `Planned:` and links to the roadmap or to
its row of [Known debt](debt.md#known-debt), or with `Not tested:` and links
to its row of Known debt. An entry needs at least one tested claim, unless
every claim in it is planned. Where the tests run (`ci-fast`, `ci-full`,
`nightly`) is in [what each tool covers](FOUNDATIONS.md#what-each-tool-covers).

Every boot scenario that starts the base (`scenario boots_to_kernel_with_128_mib`
and the others that call `xtask/src/scenarios.rs::boots_with`) also runs the
kernel's own checks of user mode and the shell's commands, so a claim names
the shared check once instead of every scenario.

## No page writable and executable

- The kernel's code is read only and its data never runs:
  `scenario kernel_code_is_read_only`, `scenario kernel_data_is_not_executable`.
- A CPU without the no-execute bit does not boot:
  `scenario refuses_a_cpu_without_no_execute`.
- A program image with a segment both writable and executable is refused:
  `libs/elf/src/tests.rs::rejects_segments_that_are_both_writable_and_executable`.
- A program image with more than 64 program headers is refused, so checking
  its segments and relocations takes time linear in its size:
  `libs/elf/src/tests.rs::accepts_exactly_the_bound_of_program_headers`.
- A program that writes to its own code is killed with a page fault:
  `xtask/src/scenarios.rs::boots_with`,
  `kernel/src/lib.rs::user_check_detects_wrong_outcomes_leaks_hangs_and_fixed_layouts`.

## Address space layout randomization

- The loader places the kernel at a random address on a CPU with a hardware
  generator: `xtask/src/scenarios.rs::loads_kernel`.
- The kernel's heap, stacks and register pages slide by whole 2 MiB steps
  inside their room:
  `libs/bootinfo/src/lib.rs::slides_are_aligned_and_stay_inside_the_room`,
  `libs/bootinfo/src/proofs.rs::slides_are_aligned_and_stay_inside_the_room`.
- Layout randomness comes from the kernel's `ChaCha20` pool, seeded by
  `RDSEED`, `RDRAND` or credited counter jitter; with no generator and a
  counter that does not change, no program starts:
  `kernel/src/random.rs::layout_words_never_repeat_with_or_without_cpu_generators`,
  `kernel/src/random.rs::a_counter_without_jitter_gives_no_layout_word`.
- No two programs started at boot share a code or stack address:
  `kernel/src/lib.rs::user_check_detects_wrong_outcomes_leaks_hangs_and_fixed_layouts`,
  `xtask/src/scenarios.rs::boots_with`.
- The first program started at boot gets new code and stack addresses on
  each boot, and a program the kernel restarts gets a new stack on each run:
  `scenario moves_programs_on_every_boot`.
- The loader puts the physical window at a new address on each boot, read
  from the page tables through the QEMU monitor, so the guest prints none:
  `scenario moves_programs_on_every_boot`.
- The loader relocates only data that it then maps read only through the
  image, for the kernel too (CR0.WP), checked at boot through the running
  page tables (the physical window still maps those frames writable, a row
  of [Known debt](debt.md#known-debt)):
  `adkos: check relocations read-only ok` in `xtask/src/scenarios.rs::boots_with`.
- A failed attempt to take a kernel lock without waiting leaves it with its
  holder, so two CPUs never change what it guards at once:
  `adkos: check locks ok` in `xtask/src/scenarios.rs::boots_from`,
  `checks=7` in `scenario shows_every_check_in_selftest`, and the Loom
  models of `loom/src/lock_tests.rs`, which also check that the next holder
  sees what the last one wrote and that interrupts come back as they were.

## Process and device isolation

- A program cannot read the kernel, run privileged instructions or reach
  user pages from the kernel by mistake:
  `xtask/src/scenarios.rs::boots_with`,
  `scenario isolates_user_mode_with_smep_smap_and_umip`,
  `scenario null_dereference_faults`, `scenario stack_overflow_hits_the_guard_page`.
- A program cannot read the CPU's performance counters on x86_64: the
  kernel clears `CR4.PCE` as it starts each CPU, and the boot check kills a
  program that runs `rdpmc`:
  `kernel/src/lib.rs::start_reports_memory_and_checks_frames`,
  `xtask/src/scenarios.rs::boots_with`.
- A handle is used only with the rights it holds, a copy never widens them
  and an expired handle is revoked:
  `kernel/src/process/proofs.rs::check_grants_only_held_rights`,
  `kernel/src/process/proofs.rs::duplicate_never_widens_rights_or_passes_the_limit`,
  `kernel/src/process/proofs.rs::expire_removes_exactly_the_handles_past_their_deadline`,
  `kernel/src/process/tests.rs::duplicates_only_narrow_rights_and_denials_are_audited`,
  `kernel/src/process/tests.rs::a_handle_without_the_duplicate_right_is_not_copied`,
  `kernel/src/process/tests.rs::expired_handles_are_revoked_and_release_their_objects`,
  `kernel/src/process/tests.rs::duplicates_never_outlive_the_handle_they_come_from`.
- A peer that reads slowly holds at most 16 of a sender's messages, so
  the sender's other channels and the quota it lends its programs keep
  working, and a sender that floods an end shared with others leaves them
  their room; only a sender out of its whole quota is pushed back everywhere:
  `kernel/src/process/tests.rs::a_full_channel_pushes_back_and_leaves_the_senders_quota_to_its_other_channels`,
  `kernel/src/process/tests.rs::a_sender_flooding_a_shared_end_leaves_the_other_senders_their_room`,
  `kernel/src/process/tests.rs::a_sender_out_of_quota_is_pushed_back_on_every_channel`.
- Two program lifecycles give back what they take: after 16 warm-up rounds
  and 72 more of a file written by the shell and mapped into `shout`, and a
  directory made and removed, every process left holds the handles it held
  before them, and the kernel's free memory is within 1 KiB per round of it,
  so a page kept per round fails (network programs are not covered: QEMU's
  card reaches the network only in test mode, which opens no disk):
  `scenario gives_back_what_every_lifecycle_takes`. The file system's page
  cache and its cache of verified tree nodes are each allocated once at
  mount, and rewriting files and making and removing directories allocates
  nothing that stays: `libs/fs/tests/cache_memory.rs::the_caches_never_grow_after_mount`.
- No ambient authority: a program gets only the handles it is given, a bad
  handle, address or call is an error, and devices are reached only through
  their rights:
  `kernel/src/process/tests.rs::launched_programs_receive_the_handles_they_are_given`,
  `kernel/src/process/tests.rs::bad_handles_addresses_calls_and_objects_are_errors`,
  `kernel/src/process/tests.rs::devices_are_reached_only_through_their_rights`,
  `kernel/src/process/tests.rs::reads_the_boot_log_only_through_a_log_handle_with_the_read_right`,
  `kernel/src/process/fuzz.rs::random_system_calls_never_panic_or_leak`.
- Bus mastering is off on every endpoint but those that need it:
  `kernel/src/tests/pci_tests.rs::bus_mastering_stops_on_endpoints_except_the_iommu_usb_and_a_shown_display`,
  `kernel/src/tests/pci_tests.rs::bus_mastering_stops_past_a_gap_that_drivers_are_not_offered`.
- A system call never copies through a page of device registers or the
  framebuffer, so a driver cannot make the kernel touch device memory
  through the physical window, nor stop it with registers past its end:
  `xtask/src/scenarios.rs::checks_kernel_page_tables`.
- A device cannot make the kernel write past its own registers: the MSI-X
  entry the kernel programs must lie on registers of the device that no
  memory, kernel register or other device holds or decodes, and a refused
  table leaves the device's memory decoding and MSI-X off:
  `kernel/src/lib.rs::the_kernel_writes_a_message_table_only_on_the_device_own_pages`,
  `kernel/src/lib.rs::a_message_table_on_another_device_registers_is_not_written`,
  `kernel/src/lib.rs::a_refused_message_table_leaves_memory_decoding_and_msix_off`.
- Every IOMMU unit blocks DMA from the loader on, and a device reaches only
  the pages mapped for it:
  `xtask/src/scenarios.rs::isolation_holds`,
  `libs/iommu/src/tests.rs::an_enabled_unit_blocks_devices_until_they_are_attached`,
  `libs/iommu/src/tests.rs::devices_reach_only_the_pages_mapped_for_them`,
  `libs/iommu/src/amd/tests.rs::devices_are_blocked_until_attached_and_reach_only_their_pages`,
  `libs/iommu/src/amd/tests.rs::an_adopted_unit_that_stops_answering_keeps_blocking`,
  `user/src/tests.rs::dma_stays_inside_its_pages`,
  `scenario isolates_device_dma_with_an_iommu`,
  `scenario isolates_device_dma_with_an_amd_iommu`.
- DMA runs are whole frames that overlap neither each other, the kernel
  image nor the allocator's own map, so two buffers, however small, never
  share a frame:
  `kernel/src/memory.rs::small_runs_for_two_owners_never_share_a_frame`,
  `kernel/src/memory.rs::contiguous_runs_are_free_aligned_and_taken_whole`.
- Only a device isolated by an IOMMU with interrupt remapping gets DMA:
  `kernel/src/lib.rs::only_devices_isolated_by_an_iommu_get_dma`,
  `libs/iommu/src/amd/tests.rs::only_remapped_vectors_reach_the_processor`,
  `libs/iommu/src/tests.rs::interrupts_are_remapped_through_the_invalidation_queue`,
  `scenario refuses_dma_without_interrupt_remapping`,
  `scenario refuses_dma_without_an_iommu`,
  `scenario stops_on_a_pci_segment_other_than_0`.
- A virtio device whose DMA bypasses the IOMMU (one that does not offer
  `VIRTIO_F_ACCESS_PLATFORM`) is never counted as isolated and gets DMA
  only in test mode or without an IOMMU; one that offers it is isolated
  like any other device, and a legacy-only one gets no driver:
  `kernel/src/lib.rs::a_virtio_device_that_bypasses_the_iommu_is_never_called_isolated_and_gets_dma_only_in_test_mode`,
  `kernel/src/lib.rs::only_a_virtio_device_without_access_platform_is_marked_as_bypassing_the_iommu`,
  `kernel/src/lib.rs::a_legacy_only_virtio_device_gets_no_driver_and_keeps_its_registers_reserved`,
  `scenario refuses_dma_to_virtio_that_bypasses_the_iommu`,
  `scenario drives_modern_virtio_behind_an_iommu`,
  `scenario uses_the_network_in_test_mode`.
- A driver reads only its own device's configuration space, and a virtio
  driver uses only structures inside the registers it was given:
  `kernel/src/process/tests.rs::a_driver_reads_only_its_own_devices_configuration_and_never_past_its_end`,
  `user/src/tests.rs::a_virtio_layout_lies_in_the_common_configuration_s_bar_and_registers`.
- Once the DMA probe sees an IOMMU let a stray DMA through, or cannot run
  on a machine with an IOMMU, no driven device gets DMA outside test mode
  (without an IOMMU, the `no-iommu` mode keeps its DMA), and every page fault
  in AMD-Vi's event log is found from any position:
  `kernel/src/lib.rs::only_test_mode_gives_dma_once_a_probe_sees_a_stray_dma_go_through_or_cannot_run`,
  `kernel/src/lib.rs::a_probe_device_without_an_iommu_keeps_the_no_iommu_mode_working`,
  `libs/iommu/src/amd/tests.rs::a_page_fault_is_found_from_any_head_after_any_number_of_events`.
- The image that ships never runs the DMA probe, and the probe drives only
  registers claimed as a driver's, never memory or another device's
  registers:
  `kernel/src/lib.rs::only_a_kernel_built_for_the_scenarios_drives_the_dma_probe`,
  `kernel/src/lib.rs::the_dma_probe_gets_only_registers_claimed_as_a_drivers`,
  `kernel/src/lib.rs::no_driver_gets_the_registers_of_an_edu_device`,
  `scenario runs_no_dma_probe`.
- Every invalidation completes before a frame is reused, and a domain that
  cannot be cleared keeps its frames:
  `libs/iommu/src/tests.rs::invalidations_flush_the_write_buffer_drain_dma_and_check_they_were_done`,
  `libs/iommu/src/tests.rs::an_invalidation_the_unit_did_not_perform_is_an_error`,
  `libs/iommu/src/tests.rs::a_domain_that_cannot_be_cleared_keeps_its_tables`,
  `libs/iommu/src/amd/tests.rs::a_domain_that_cannot_be_cleared_keeps_its_tables`,
  `libs/iommu/src/tests.rs::clearing_a_domain_cuts_its_device_off_and_frees_its_tables`.
- No device gets address translation services:
  `libs/iommu/src/tests.rs::context_entries_accept_untranslated_requests_only`,
  `libs/iommu/src/amd/tests.rs::device_entries_leave_ats_off`.
- ACS is turned on wherever it is offered, devices that can reach each other
  without the IOMMU share a group, and only one device of a group gets DMA:
  `kernel/src/topology/tests.rs::acs_isolation_is_turned_on_where_a_function_offers_it`,
  `kernel/src/topology/tests.rs::without_acs_devices_behind_one_root_slot_share_a_group`,
  `kernel/src/topology/tests.rs::a_root_port_without_acs_reaches_what_is_below_the_other_ports_of_its_slot`,
  `kernel/src/topology/tests.rs::a_function_without_acs_beside_an_upstream_port_reaches_what_is_below_it`,
  `kernel/src/topology/tests.rs::only_one_device_of_a_group_is_alone`,
  `kernel/src/topology/tests.rs::requests_through_bridges_take_the_ids_linux_would_alias`.

- Planned: with hot plug, a device plugged in while the session is locked
  stays in a blocked domain with no driver until the session is unlocked, a
  row of [Known debt](debt.md#known-debt).
- Planned: page tables and IOMMU tables in a physical zone of their own,
  with guard rows against user memory, and memory encryption where the
  firmware offers it, a row of [Known debt](debt.md#known-debt).

## Transient execution mitigations

- Each CPU gets the mitigations its identification and microcode call for:
  `kernel/src/speculation.rs::a_recent_intel_cpu_gets_enhanced_ibrs_bhi_ibpb_and_verw`,
  `kernel/src/speculation.rs::an_old_intel_cpu_without_enhanced_ibrs_sets_ibrs_on_entry`,
  `kernel/src/speculation.rs::amd_cpus_open_to_retbleed_or_srso_get_ibpb_on_every_entry`,
  `kernel/src/speculation.rs::an_amd_cpu_open_to_tsa_clears_buffers_with_verw`,
  `kernel/src/speculation.rs::only_intel_cpus_without_rdcl_no_isolate_page_tables`,
  `scenario isolates_kernel_page_tables_on_intel`.
- System call numbers and handle indices are masked against Spectre v1:
  `kernel/src/speculation.rs::indexes_inside_the_bound_are_kept_and_the_rest_refused`.
- The kernel's code never jumps through a compiler jump table, so a system
  call number cannot pick the target of an indirect jump through one; every
  xtask build of the kernel checks its machine code:
  `xtask/src/jump_tables.rs::a_match_compiled_to_a_table_in_the_kernel_is_found`,
  `xtask/src/jump_tables.rs::only_the_precompiled_core_tables_and_other_indirect_jumps_pass`,
  `xtask/src/jump_tables.rs::output_without_kernel_code_fails`.
- SMT siblings stay offline:
  `kernel/src/cores.rs::with_two_threads_per_core_only_the_first_of_each_starts`,
  `kernel/src/cores.rs::the_boot_processors_sibling_stays_off_whichever_thread_boots`,
  `scenario keeps_smt_siblings_offline`.
- No program runs on a CPU that would leave the kernel open to it:
  `kernel/src/speculation.rs::user_code_runs_only_when_nothing_is_left_open`,
  `scenario runs_no_programs_on_a_cpu_without_branch_controls`.

- Planned: an NMI or machine check that lands inside another entry repeats
  its barriers, a row of [Known debt](debt.md#known-debt).

## Hardware control-flow protection

- Planned: CET shadow stacks and indirect branch tracking, pointer
  authentication and branch target identification, items 12 and 26 of the
  [roadmap](roadmap.md#roadmap).

## Time protection

- Planned: a partitioned last-level cache and core state flushed between
  domains of different trust, item 17 of the [roadmap](roadmap.md#roadmap).

## Randomness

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
- `users` mixes the TPM's `GetRandom` into every byte of the secrets it
  draws, and refuses an answer of another length:
  `libs/tpm/src/tests.rs::tpm_randomness_is_mixed_into_every_byte_in_chunks`,
  `libs/tpm/src/tests.rs::a_tpm_answer_of_another_length_or_with_more_after_it_is_refused`.

## Secrets as kernel objects

- Planned: keys as kernel objects behind a key service, a row of
  [Known debt](debt.md#known-debt).

## Signed and measured boot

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
  but opens nothing; see [Known debt](debt.md#known-debt)):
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
  [Known debt](debt.md#known-debt).

## Encrypted users and disks

- A user key needs the password, the machine secret sealed in the TPM and
  the account's name:
  `libs/vault/src/tests.rs::the_user_key_needs_the_password_the_machine_secret_and_the_name`,
  `scenario keeps_users_encrypted_with_a_tpm`,
  `scenario keeps_users_sealed_with_a_crb_tpm`.
- The text of a `set` on a user, a new password, a wrong password and the
  password at an unlock, typed in the shell, never reach the serial port,
  and once the user is locked no copy of their text is left in the
  guest's memory (copies kept in other forms are a row of
  [Known debt](debt.md#known-debt)): `scenario forgets_what_was_typed_as_a_secret`.
  The shell wipes a line, its replies and what it printed once they are
  done, and the line editor leaves nothing past a line's end; a program
  wipes each message it encoded once it is sent, `users` wipes each request
  it served, and the kernel wipes each message, and the bytes it reads from
  a program to queue or write them, when it frees them:
  `libs/console/src/tests.rs::a_line_left_out_of_the_history_leaves_nothing_behind`,
  `libs/console/src/tests.rs::deleted_keys_leave_nothing_past_the_line`.
  Unlocking frees neither Argon2id's work area nor the stretched password
  with the machine secret, which would open the account without the
  password, before wiping them:
  `libs/vault/tests/freed_memory.rs::unlocking_frees_neither_the_stretched_password_nor_argon2s_memory_unwiped`.
  A line with a user's text is kept out of the log and the history:
  `libs/shell/src/tests.rs::an_items_text_is_neither_echoed_nor_remembered`,
  `libs/shell/src/tests.rs::echo_never_shows_what_follows_a_user_action`.
- The machine secret is sealed to the loader, the Secure Boot state, the
  boot options, the root key and the release index, so another loader or
  options cannot release it:
  `libs/tpm/src/tests.rs::the_seal_policy_binds_the_boot_and_the_release_index_with_no_options_and_pcr_15_reset`,
  `libs/tpm/src/tests.rs::the_seal_policy_requires_exactly_the_release_values`,
  `xtask/src/scenarios.rs::keeps_the_seal_from_another_loader_and_options`.
- Each file has its own key, and a changed or moved file fails to open:
  `libs/vault/src/tests.rs::files_have_their_own_key_and_detect_tampering_or_renaming`.
- A password can change, and the old one stops opening the account:
  `scenario keeps_users_encrypted_with_a_tpm`.
- A server's generated secret opens its disk but does not prove the owner:
  `libs/vault/src/volume/tests.rs::a_servers_disk_secret_does_not_prove_the_owner`.
- Planned: a disk slot held for an organization opens the volume and never
  an account, since no account key can be derived from the volume key or from
  any slot, and every user sees at login that such a slot exists
  ([roadmap](roadmap.md#stage-2-the-base-complete-in-qemu), item 10).
- Planned: removing a user or resetting the machine destroys a key held in
  the TPM, so their data becomes unreadable, the erasure row of
  [Known debt](debt.md#known-debt).
- The disk opens only with the TPM and a typed secret, or the recovery code,
  never with the TPM alone or a weak secret:
  `libs/vault/src/volume/tests.rs::the_pin_slot_needs_both_the_pin_and_the_tpm`,
  `libs/vault/src/volume/tests.rs::no_slot_opens_with_the_tpm_alone_or_a_weak_pin`,
  `libs/vault/src/volume/tests.rs::the_recovery_code_opens_without_the_tpm`,
  `libs/vault/src/volume/tests.rs::a_changed_header_opens_nothing`,
  `xtask/src/scenarios.rs::reboots_with_the_same_and_a_new_tpm`.
- A volume header names what sealed its blob, an unknown sealer, a blob
  where nothing was sealed or a seal without a blob is refused, and disks
  of older formats are refused to be installed again:
  `libs/vault/src/volume/tests.rs::headers_pack_the_sealer_and_its_blob_before_the_slots`,
  `libs/vault/src/volume/tests.rs::an_unknown_sealer_is_refused`,
  `libs/vault/src/volume/tests.rs::nothing_sealed_holds_no_blob`,
  `libs/vault/src/volume/tests.rs::a_seal_holds_a_blob`,
  `libs/vault/src/area/tests.rs::older_formats_are_refused_as_older`.
- A disk's header area, whatever is written to it, never panics its
  readers, gives the newest copy whose checksum holds, and a replacement cut
  by a power loss at any sector leaves the old header or the new one; a
  changed slot header never passes its MAC (the sealer and the sealed blob
  before it are outside the MAC):
  `libs/vault/src/area/props.rs::a_cut_replacement_leaves_the_old_header_or_the_new_one`,
  `fuzz vault_header`.
- The volume is encrypted with AES-256-XTS and its blocks are authenticated
  against changes, moves and older copies:
  `libs/crypto/src/tests.rs::xts_matches_openssl_and_round_trips`,
  `libs/fs/src/tests.rs::a_sealed_volume_keeps_its_files_and_needs_its_key`,
  `libs/fs/src/tests.rs::a_changed_block_fails_to_read`,
  `libs/fs/src/tests.rs::a_moved_block_fails_to_read`,
  `libs/fs/src/tests.rs::an_older_block_or_tree_node_fails_to_read`,
  `xtask/src/scenarios.rs::refuses_a_plain_disk_in_place_of_the_encrypted_one`.
- Planned: Adiantum on CPUs without AES instructions, a row of
  [Known debt](debt.md#known-debt).

## Cryptography

- Signatures pair ML-DSA-65 with Ed25519 and both must verify; the root of
  trust adds SLH-DSA:
  `libs/sign/src/tests.rs::either_broken_half_rejects_the_signature`,
  `libs/sign/src/tests.rs::root_signatures_need_all_three_algorithms`.
- The chain lengths, FORS leaves and hypertree positions SLH-DSA
  verification derives from any digest fall within FIPS 205's ranges, so no
  step underflows and no checksum or position is truncated:
  `libs/sign/src/slhdsa/proofs.rs::chains_stay_inside_their_length`,
  `libs/sign/src/slhdsa/proofs.rs::fors_leaves_stay_inside_their_tree`,
  `libs/sign/src/slhdsa/proofs.rs::hypertree_indices_stay_inside_their_tree`.
- The primitives, ours and those of the crates behind our modules, match official vectors:
  `libs/sign/src/tests.rs::ed25519_matches_rfc_8032`,
  `libs/sign/src/tests.rs::sha384_matches_the_nist_examples`,
  `libs/crypto/src/tests.rs::aes_256_matches_openssl_and_decrypts`,
  `libs/crypto/src/tests.rs::argon2id_matches_the_reference_implementation`,
  `libs/crypto/src/p256/tests.rs::agrees_with_rfc_5903`,
  `libs/crypto/src/aes/tests.rs::the_circuit_matches_the_standard_boxes_for_every_byte`.
- AES, the sealing AEAD, tag comparison, HMAC, the hashes, P-256 and
  Ed25519 signing take the same time for every secret input:
  `libs/crypto/tests/timing.rs::the_key_schedule_takes_the_same_time_for_every_key`,
  `libs/crypto/tests/timing.rs::sector_encryption_takes_the_same_time_for_every_key`,
  `libs/crypto/tests/timing.rs::sealing_takes_the_same_time_for_every_cipher_key`,
  `libs/crypto/tests/timing.rs::tags_compare_in_the_same_time_wherever_they_differ`,
  `libs/crypto/tests/timing.rs::hmac_takes_the_same_time_for_every_key`,
  `libs/crypto/tests/timing.rs::hashes_take_the_same_time_for_every_secret`,
  `libs/crypto/tests/timing.rs::p256_keys_take_the_same_time_for_every_secret`,
  `libs/crypto/tests/timing.rs::ed25519_signs_in_the_same_time_for_every_seed`.
- Not tested: the timing of Argon2id, ML-DSA and SLH-DSA signing, a row of
  [Known debt](debt.md#known-debt).
- Users, files and disks use 256-bit symmetric keys:
  `libs/crypto/src/tests.rs::aes_256_matches_openssl_and_decrypts`,
  `libs/crypto/src/tests.rs::xts_matches_openssl_and_round_trips`,
  `libs/crypto/src/tests.rs::sealed_data_opens_only_unchanged_with_the_same_key`.
- Planned: 256-bit tags for sealed `adkfs` volumes, and AES-256 and SHA-384
  on every TPM, the post-quantum row of [Known debt](debt.md#known-debt).
- The TPM is never the only guard of a key, and its seal records the bank
  and cipher it used:
  `libs/vault/src/volume/tests.rs::no_slot_opens_with_the_tpm_alone_or_a_weak_pin`,
  `libs/tpm/src/tests.rs::sealed_blobs_carry_their_profile_and_the_pinned_name`,
  `libs/tpm/src/tests.rs::the_session_is_salted_and_encrypts_with_xor`.
- Planned: key exchange with X25519 and ML-KEM-768, with TLS in item 9 of
  the [roadmap](roadmap.md#roadmap).

## Test mode

- Test mode starts no `files` or `users` and serves no disk, turns every
  disk off but NVMe and AHCI ones, and its shell waits for the report; a normal boot
  starts them:
  `kernel/src/lib.rs::test_mode_starts_no_files_or_users`,
  `kernel/src/lib.rs::test_mode_leaves_every_disk_off`,
  `scenario shows_every_check_in_selftest`.
- In test mode `xhci`, `nvme` and `ahci` show the IOMMU blocking a DMA of
  their controller at an address no domain maps; `nvme` and `ahci` start
  only for that, and make it with what the controller writes back for one
  command that moves no data (`GET FEATURES`, `CHECK POWER MODE`), so
  nothing touches the disk, which stays unchanged; a controller
  no IOMMU serves, or whose IOMMU the kernel's probe saw let a stray DMA
  through, is never even reset;
  the report counts, for each kind of driver that tries, those that showed
  it:
  `user/src/driver.rs::a_device_that_keeps_faulting_is_never_sent`,
  `user/src/driver.rs::without_an_iommu_or_a_reset_the_device_is_never_sent`,
  `user/src/driver.rs::a_reset_that_fails_after_a_stray_is_a_no`,
  `kernel/src/lib.rs::test_mode_drives_nvme_and_ahci_disks_only_to_prove_their_dma_blocked`,
  `kernel/src/lib.rs::test_mode_starts_nvme_with_the_test_flag_and_no_files`,
  `libs/report/src/tests.rs::the_dma_proof_counts_each_kind_of_driver_that_tries_and_names_those_that_showed_nothing`,
  `scenario proves_nvme_dma_blocked_in_test_mode`,
  `scenario sends_no_stray_nvme_dma_without_an_iommu_in_test_mode`,
  `scenario proves_ahci_dma_blocked_in_test_mode`,
  `scenario sends_no_stray_ahci_dma_without_an_iommu_in_test_mode`.
- Apart from the `no-iommu` install mode ([Install modes](#install-modes)),
  only test mode relaxes the DMA rules, and the report names each device
  that gets DMA only through it; there a machine without an IOMMU saves its
  report:
  `kernel/src/lib.rs::test_mode_gives_dma_without_an_iommu_but_not_past_one`,
  `scenario saves_the_report_without_an_iommu_in_test_mode`.
- The report's summary holds only the keys each section allows; its
  header takes the machine only from the kernel's own lines, never from a
  line a program wrote, and its USB devices only known words of the `xhci`
  drivers' lines, never what a device wrote:
  `libs/report/src/tests.rs::a_section_holds_only_the_keys_it_allows`,
  `libs/report/src/tests.rs::takes_the_header_only_from_the_kernels_own_lines`,
  `libs/report/src/tests.rs::a_value_keeps_only_one_line_of_printable_ascii`,
  `libs/report/src/tests.rs::a_device_section_takes_only_pci_addresses`,
  `libs/report/src/tests.rs::describes_each_usb_controller_and_device_from_its_drivers_lines_alone`.
- In the image that ships, only test mode makes the serial port a full console: outside it, what
  programs write never reaches the serial port, which shows the kernel's
  own messages alone, and `input` gets neither its ports nor its interrupt,
  so no one types through it:
  `kernel/src/process/tests.rs::a_closed_console_takes_writes_but_shows_nothing`,
  `kernel/src/lib.rs::outside_test_mode_the_serial_port_takes_no_keys`,
  `scenario keeps_the_serial_port_quiet`.
- Outside test mode the kernel's own lines about a program carry no number
  the program chose (its exit code, faulting address, stack or the handles
  it named), each process gets at most one audit line a second, and a
  launched program's end is told to its parent alone:
  `kernel/src/process/tests.rs::outside_test_mode_audits_carry_no_chosen_number_and_are_rate_limited`,
  `kernel/src/lib.rs::outside_test_mode_a_run_reports_no_number_the_program_chose`,
  `kernel/src/process/tests.rs::outside_test_mode_a_childs_end_is_told_only_to_its_parent`,
  `scenario keeps_the_serial_port_quiet`.
- Outside test mode the image that ships ignores the test boot options, so a written
  ESP cannot make it fault on purpose, run the stress check or open the
  `echo` port: `kernel/src/lib.rs::test_options_need_test_mode`.
- Outside test mode the launcher starts none of the test programs of the
  boot archive, only signed programs from disk; the image that ships leaves
  `shout`, `fetch` and `crowd` out of the archive:
  `kernel/src/process/tests.rs::outside_test_mode_no_test_program_is_launched`.
- Each `xhci` serves the reports zone on a channel of its own, so no two
  drivers answer on one channel (`selftest` saves to the first channel that
  serves a zone, so a stick on an earlier controller still takes the report):
  `kernel/src/lib.rs::each_xhci_serves_its_own_reports_channel`.

## Install modes

- The mode is read from the data partition, an unknown one is refused,
  and every mode but `strict` has a mark the loader measures into PCR 13;
  the installed disk measures the `no-iommu` mark:
  `libs/gpt/src/installed/tests.rs::a_mode_reads_back_and_an_unknown_one_is_refused`,
  `libs/gpt/src/installed/tests.rs::the_data_partition_names_the_mode_or_its_absence`,
  `scenario boots_the_install_image`.
- `users` seals a `no-iommu` disk to PCR 13 with its mark alone, records
  the mode in the authenticated header, and refuses to seal it again under
  the other mode:
  `libs/tpm/src/tests.rs::a_mode_mark_moves_pcr_13_as_one_extend_from_its_reset_value`,
  `libs/vault/src/volume/tests.rs::the_mode_record_is_authenticated_and_strict_when_absent`,
  `scenario boots_the_install_image`.
- The boot information gives no mode for a value the kernel does not know,
  and the kernel then keeps the disk and the accounts closed:
  `libs/bootinfo/src/lib.rs::the_mode_is_strict_from_an_older_loader_and_unknown_values_are_refused`,
  `kernel/src/lib.rs::an_unknown_install_mode_keeps_the_disk_and_the_accounts_closed`.
- In `no-iommu` mode the kernel warns on every boot and gives a device DMA
  without an IOMMU only on a machine that has none:
  `libs/iommu/src/tests.rs::only_test_and_no_iommu_mode_give_dma_without_an_iommu_and_only_test_mode_past_one`,
  `kernel/src/lib.rs::no_iommu_mode_gives_dma_only_on_a_machine_without_an_iommu`,
  `scenario boots_the_install_image`.
- The install image does the same, so it installs on a machine without an
  IOMMU, which `sys/machine` reports, and the installer checks the TPM and
  the IOMMU each mode needs:
  `kernel/src/lib.rs::an_install_image_warns_and_gives_dma_without_an_iommu_only_where_there_is_none`,
  `libs/shell/src/tests.rs::the_machine_check_asks_for_a_tpm_and_an_iommu_that_remaps_or_none_for_no_iommu`,
  `scenario boots_the_install_image`.

## Proofs and fuzzing

- The handle table, rings, the wire decoder and the `adkfs` journal are
  proved for bounded inputs:
  `kernel/src/process/proofs.rs::contains_is_the_subset_relation`,
  `kernel/src/process/proofs.rs::close_frees_only_the_named_slot_and_it_is_reused`,
  `kernel/src/process/proofs.rs::memory_is_freed_once_after_its_last_reference`,
  `libs/ring/src/proofs.rs::hostile_shared_words_never_break_the_ring`,
  `libs/wire/src/proofs.rs::hostile_handles_never_break_the_decoder`,
  `libs/fs/src/proofs.rs::a_hostile_descriptor_never_targets_the_journal`.
- The kernel's walk of a device's PCI configuration space ends, reads and
  writes only that device's dwords and hands out only MSI and MSI-X
  capability offsets that fit, whatever the device answers; scans, BAR sizing
  and bridge windows hold against any configuration space:
  `kernel/src/pci.rs::the_msi_walk_ends_and_stays_inside_the_config_space`,
  `kernel/src/pci.rs::the_msix_walk_ends_and_stays_inside_the_config_space`,
  `fuzz pci_config`.
- What a hostile USB device answers (configuration, hub and device
  descriptors, bulk-only status wrappers and READ CAPACITY) never panics the
  `xhci` driver's parsers, and a keyboard or storage interface is accepted
  only with real endpoints, never the control endpoint 0 and never with
  empty packets:
  `libs/hid/src/proofs.rs::a_hostile_keyboard_never_gets_the_control_endpoint_or_empty_packets`,
  `libs/hid/src/proofs.rs::hostile_storage_never_gets_the_control_endpoint_or_empty_packets`,
  `libs/hid/src/tests.rs::a_keyboard_endpoint_is_never_the_control_endpoint_or_empty`,
  `fuzz usb_descriptors`.
- Whatever a hostile xHCI controller or hub reports never moves the
  driver's ring offsets out of their ring, never completes a wait with an
  event of another endpoint, never routes a device past five hubs or out of
  its four bits of the route string, and never loops through the
  controller's capability list:
  `libs/hid/src/xhci/tests.rs::only_the_wanted_endpoint_completes_a_transfer`,
  `libs/hid/src/xhci/tests.rs::a_route_holds_each_hub_port_and_stops_at_five_hubs`,
  `libs/hid/src/xhci/tests.rs::the_legacy_capability_is_found_and_a_loop_ends`,
  `fuzz xhci_controller`.
- Whatever a hostile NVMe controller or SATA disk reports never panics the
  readers of `nvme` and `ahci`: queues get 2 to 16 entries whatever the
  controller's maximum, including 0xffff, a command completes only in its
  own phase with its own identifier and status 0, queue positions stay
  inside their queue, and a disk is taken only with 512-byte sectors, over
  NVMe without metadata and over AHCI with 48-bit addresses and fewer than 2^48 of them:
  `libs/disk/src/nvme/tests.rs::every_reported_queue_maximum_fits`,
  `libs/disk/src/nvme/tests.rs::a_completion_counts_only_in_its_phase_and_for_its_command`,
  `libs/disk/src/ahci/tests.rs::every_sector_count_bit_below_48_is_taken_and_none_above`,
  `libs/disk/src/ahci/tests.rs::a_disk_without_48_bit_addresses_is_refused`,
  `libs/disk/src/nvme/tests.rs::a_format_with_metadata_is_refused`,
  `fuzz nvme_answers`, `fuzz ahci_answers`.
- Whatever ACPI tables a valid root table lists, with any entries at any
  address, and whatever SMBIOS tables follow, every reader the loader and
  the kernel use on them returns without a panic; when no other PCI
  segment is found every ECAM region and IOMMU unit they give is on
  segment 0, as the kernel then assumes; every PCI configuration dword
  read through the ECAM regions kept lies inside them, above the first
  MiB and outside memory; and the chipset's port blocks and a console
  UART behind ports end inside the port space:
  `fuzz acpi_tables`.
- Whatever a fake TPM or a device on its bus answers never panics the
  readers of TPM answers and sealed blobs, an answer's declared size is used
  only once checked, and no answer that should carry the TPM's HMAC is
  accepted without it or after a change:
  `libs/tpm/src/proofs.rs::the_declared_size_is_checked_before_use`,
  `fuzz tpm_responses`.
- A firmware memory map with overlapping, repeated, touching or unaligned
  descriptors, or ones that run past the end of the address space, never
  makes reserved or loader memory free: the kernel's map has no overlaps and
  leaves none of the kernel's own pages free or reclaimable, and its frame
  allocator never hands out a frame twice, below 1 MiB, inside its own free
  map or in memory any descriptor reserves:
  `libs/bootinfo/src/lib.rs::overlapping_regions_give_the_shared_pages_to_the_one_that_is_not_free`,
  `libs/bootinfo/src/lib.rs::the_kernel_map_has_no_overlaps_and_keeps_the_kernel_pages`,
  `libs/bootinfo/src/lib.rs::kernel_pages_the_firmware_also_calls_acpi_reclaimable_stay_the_kernels`,
  `libs/bootinfo/src/lib.rs::unaligned_regions_round_so_that_usable_memory_never_grows`,
  `libs/bootinfo/src/lib.rs::regions_that_run_past_the_end_of_the_address_space_stop_before_the_last_page`,
  `libs/bootinfo/src/lib.rs::a_large_group_of_overlaps_becomes_one_region_of_the_least_free_kind`,
  `fuzz boot_handoff`.
- A hostile initrd archive, with or without right header checksums, never
  panics its reader; every file it gives has a name, and its data lies
  inside the archive, on a block boundary, after its own header and after
  the file before; nothing follows an error; and every file that ends
  before the first changed byte still reads back exactly, in its place. An
  archive the base writes, with names of 1 to 99 letters, reads back
  exactly:
  `fuzz initrd_archive`.
- A hostile disk's or USB stick's partition table never panics its reader,
  every partition it lists lies inside the disk and outside both tables, and
  changing a partition's attributes writes only table blocks and reads back.
  The slots are the slot partitions listed; over the first four, which the
  loader keeps, starting a boot picks a bootable slot of the highest
  priority, spends one of its tries unless it booted before, leaves only it
  on trial and keeps every other attribute bit, and the first slot on trial
  with its token is the one booted; a boot token is never 0; and the mode
  the loader reads is that of the first data partition:
  `fuzz gpt_table`.
- A hostile UEFI device path makes the loader read only node headers,
  reached node by node from the start and none starting past 4 KiB; a
  length it takes ends at an end node; and the disk it takes as the one it
  was started from is the longest whose path is a strict prefix of the
  partition's:
  `libs/gpt/src/tests.rs::a_device_path_may_reach_but_not_pass_the_bound`,
  `fuzz device_path`.
- A hostile TPM event log, changed on disk or by code that ran before the
  loader, never panics its readers, a loader passes only when its own hash
  is the one measured, and a key taken from it is refused under any PCR 7
  one bit away from the TPM's or any other staged `db` or `KEK`:
  `fuzz tpm_event_log`.
- A hostile program image never panics its parser, and one it accepts has
  segments whose bytes lie inside the file, whose memory ranges never
  share a byte and that are never both writable and executable, its entry
  inside an executable segment, and every relocation patching eight bytes of
  writable data, none in an image at a fixed address:
  `fuzz elf_image`.
- Any bytes a peer sends as a request, an event or a reply of any protocol
  never panic the decoders the IDL generates, and whatever they accept
  encodes back to the same bytes and handles:
  `fuzz protocol_bytes`,
  `xtask/src/main.rs::hostile_bytes_reach_every_request_event_and_reply_of_every_protocol`.
  For every message without text or lists of more than 4 items, Kani
  proves the same for any body of up to 32 bytes with up to two handles,
  at any level; the others are left to the fuzzer, as UTF-8 validation and
  long lists are too large for CBMC:
  `libs/protocols/src/block.rs::read_request`,
  `libs/protocols/src/socket.rs::listen_response`,
  `xtask/src/idl/tests.rs::every_message_without_text_or_long_lists_gets_a_kani_proof`.
- Whatever a hostile disk's partition table claims, a table copy the reader
  keeps has both copies of its entries and both headers outside the usable
  blocks, so writing a partition never overwrites a table and repairing a
  table never overwrites a partition:
  `libs/gpt/src/proofs.rs::a_kept_table_lies_outside_the_partitions`.
- Parsers, rings and services are fuzzed:
  `fuzz ring_ops`, `fuzz wire_echo`, `fuzz protocols`, `fuzz serve_block`,
  `fuzz serve_file`, `fuzz serve_socket`, `fuzz fs_image`, `fuzz net_frames`,
  `fuzz dns_answer`.
- Any text typed as a shell line never panics the parser of the
  [shell's grammar](shell.md#grammar), and a line that parses reads back the
  same from the canonical form the parser writes:
  `libs/shell/src/grammar/tests.rs::written_back_lines_read_the_same`,
  `fuzz shell_line`.
- The filters never panic, whatever records a service or a program hands
  them, keep only records they were given and write each on one line, with
  its control characters escaped:
  `libs/shell/src/records/tests.rs::sorting_records_of_mixed_kinds_never_panics`,
  `libs/shell/src/records/tests.rs::a_record_is_written_on_one_line_without_control_characters`,
  `fuzz shell_records`.

## Identity and sessions

- An account's files are reached only through the session `users` answers
  while it is unlocked, and the machine's own files not at all:
  `scenario keeps_users_encrypted_with_a_tpm`.
- Planned: a user as a random ID with a key pair, a session service outside
  the shell and a portable volume per user, the identity row of
  [Known debt](debt.md#known-debt).

## Powerbox

- A program started with a file reaches that file only, and one started
  without gets none: `xtask/src/scenarios.rs::runs_programs`,
  `kernel/src/process/tests.rs::launched_programs_receive_the_handles_they_are_given`.

## Administration without root

- The owner creates an account but never learns its password or recovery
  key: the account waits for its first unlock, where its user types the
  one-use code the owner was shown and sets their own password, and that
  code opens nothing afterwards:
  `xtask/src/scenarios.rs::proves_who_creates_and_removes_accounts`. An
  owner who can write the volume can still remove or replace an account,
  for instance by putting back a saved `pending` record and claiming it
  again, but that makes a new key: what the user sealed stays unreadable,
  and their password stops working, so they notice.
- An owner who types the one-use code before the user claims an account
  that is still empty: nothing of the user's is in it yet, and the user
  notices because their code no longer opens it:
  `xtask/src/scenarios.rs::proves_who_creates_and_removes_accounts`.
- Planned: administration as a capability asked for through the trusted
  path, and the device phrase of [authority](authority.md), item 10 of the
  [roadmap](roadmap.md#roadmap).

## Protection classes

- Each class has its own key, and "only while unlocked" files close on lock
  while "after first unlock" files stay:
  `libs/vault/src/tests.rs::classes_have_their_own_keys_and_recovery_codes_are_grouped_hex`,
  `libs/vault/src/keyring/tests.rs::a_locked_account_keeps_only_its_kept_key`,
  `libs/vault/tests/keys_leave_wiped.rs::keys_that_leave_the_ring_leave_no_copy`,
  `libs/vault/src/items/tests.rs::a_locked_account_opens_only_kept_items`,
  `libs/vault/src/items/tests.rs::a_changed_class_byte_opens_nothing`,
  `fuzz vault_items`,
  `scenario keeps_users_encrypted_with_a_tpm`,
  `scenario keeps_users_sealed_with_a_crb_tpm`.

## Password attempts and unlock factors

- Wrong passwords make each account wait longer, without locking out
  another, also on a full volume:
  `libs/vault/src/attempts/tests.rs::the_delay_starts_at_the_last_free_attempt_and_doubles_up_to_an_hour`,
  `libs/vault/src/attempts/tests.rs::trying_names_that_must_wait_never_locks_out_another`,
  `libs/vault/src/account/tests.rs::an_attempt_that_cannot_be_counted_is_not_tried`,
  `libs/vault/src/account/tests.rs::a_restarted_service_still_makes_the_next_attempt_wait`,
  `xtask/src/scenarios.rs::waits_after_three_wrong_passwords`,
  `scenario throttles_passwords_on_a_full_volume`.
- A killed `users` is not restarted, so a crash cannot make it forget the
  wrong disk secrets and owner proofs it counts in memory:
  `kernel/src/lib.rs::a_killed_users_is_not_restarted_but_other_services_are`.
- The TPM's lockout counts wrong disk secrets, and it is reached through
  salted, encrypted sessions:
  `libs/tpm/src/tests.rs::the_lockout_limits_match_the_specification_encoding`,
  `libs/tpm/src/tests.rs::the_salt_session_key_and_mask_match_the_specification`,
  `libs/tpm/src/tests.rs::the_session_is_salted_and_encrypts_with_xor`.
- A recovery key resets the password and binds the account to a new machine
  secret after the TPM changed: `xtask/src/scenarios.rs::reseals_to_a_new_tpm`.
- The account's password replaces a lost recovery key, a wrong password is
  refused, and the old key then recovers nothing:
  `xtask/src/scenarios.rs::renews_the_recovery_key`.
- A changed PCR 7 seals the disk again only on a boot under exactly the
  keys enrolment staged, as the first after enrolment is, with the same
  loader in PCR 4 and an event log the TPM's PCR 7 vouches for, read
  whatever type each entry claims, showing Secure Boot on with the
  machine's own certificate as `PK` and `KEK` and the staged `db`, and
  that reseal keeps the enrolled key:
  `libs/secure-boot/src/tests.rs::secure_boot_on_with_our_keys_gives_the_enrolled_key`,
  `libs/secure-boot/src/tests.rs::secure_boot_off_or_another_pk_gives_no_key`,
  `libs/secure-boot/src/tests.rs::our_pk_under_another_kek_or_db_gives_no_key`,
  `libs/secure-boot/src/tests.rs::genuine_entries_cannot_be_hidden_behind_forged_ones`,
  `libs/secure-boot/src/tests.rs::the_configuration_must_end_with_the_separator_and_never_follow_it`,
  `libs/secure-boot/src/tests.rs::a_log_the_tpm_does_not_vouch_for_gives_no_key`,
  `libs/secure-boot/src/tests.rs::only_the_staging_key_authenticates_a_header`,
  `libs/tpm/src/tests.rs::a_boot_record_keeps_the_loader_apart`,
  `libs/tpm/src/tests.rs::a_secure_boot_keys_name_follows_from_its_modulus`,
  `xtask/src/scenarios.rs::reseals_after_enrolment`.
- A boot with Secure Boot off tells the owner how to enrol the machine's
  own key, and a boot under that key gives no warning:
  `scenario enrols_its_own_secure_boot_key_with_a_tpm`.
- Planned: FIDO2 keys and passkeys, a row of [Known debt](debt.md#known-debt).

## Key service

- Planned: keys that never leave the key service, a row of
  [Known debt](debt.md#known-debt).
- Planned: one key per device signed by the user's root key, item 18 of the
  [roadmap](roadmap.md#roadmap).
