# Install modes

Part of the [guarantees](../guarantees.md).

- The mode is read from the data partition, an unknown one is refused,
  and every mode but `strict` has a mark the loader measures into PCR 13;
  the installed disk measures the `no-iommu` or `unproven-tpm` mark:
  `libs/gpt/src/installed/tests.rs::a_mode_reads_back_and_an_unknown_one_is_refused`,
  `libs/gpt/src/installed/tests.rs::the_data_partition_names_the_mode_or_its_absence`,
  `scenario boots_the_install_image`,
  `scenario refuses_a_tpm_chip_without_its_certificate`.
- `users` seals a disk in another mode than `strict` to PCR 13 with its
  mark alone, only once the kernel says the loader named the mode the TPM
  says it measured, records the mode in the authenticated header, and
  refuses to seal it again under another mode:
  `user/src/tpm.rs::a_tpm_cannot_name_another_mode_than_the_loader`,
  `libs/tpm/src/tests.rs::a_mode_mark_moves_pcr_13_as_one_extend_from_its_reset_value`,
  `libs/vault/src/header/tests.rs::a_header_is_read_back_and_proved_only_by_its_key`,
  `scenario boots_the_install_image`.
- A TPM that may be a chip of its own seals a new disk in `strict` only
  once its endorsement key's certificate chains, checked with proved code,
  to the CA of a TPM built into the processor; `no-iommu` and
  `unproven-tpm` take any manufacturer's, and seal with a warning that
  says why the TPM is unproven when none proves it:
  `user/src/tpm.rs::strict_seals_only_with_a_proven_certificate`,
  `user/src/tpm.rs::the_modes_besides_strict_seal_with_a_warning_without_a_proven_certificate`,
  `user/src/tpm.rs::strict_takes_only_a_tpm_built_into_the_processor`,
  `libs/tpm/src/manufacturers/tests.rs::only_intels_on_die_root_is_a_processors`,
  `scenario keeps_users_encrypted_with_a_tpm`,
  `scenario refuses_a_tpm_chip_without_its_certificate`,
  `scenario boots_the_install_image`.
- The boot information gives no mode for a value the kernel does not know,
  and the kernel then keeps the disk and the accounts closed:
  `libs/bootinfo/src/lib.rs::the_mode_is_strict_from_an_older_loader_and_unknown_values_are_refused`,
  `kernel/src/lib.rs::an_unknown_install_mode_keeps_the_disk_and_the_accounts_closed`.
- In `unproven-tpm` mode the kernel warns on every boot and keeps every
  DMA rule of `strict`; the installer maps each mode the shell asks for to
  itself, and the shell takes one mode flag at most and asks for an IOMMU
  that remaps interrupts in `unproven-tpm`:
  `kernel/src/lib.rs::unproven_tpm_mode_warns_and_keeps_strict_dma`,
  `user/src/install/tests.rs::every_mode_asked_is_installed_as_itself`,
  `libs/shell/src/disk/tests.rs::install_disk_takes_a_name_a_mode_and_dry`,
  `libs/shell/src/disk/tests.rs::the_machine_check_asks_for_a_tpm_and_an_iommu_that_remaps_or_none_for_no_iommu`,
  `scenario refuses_a_tpm_chip_without_its_certificate`.
- In `no-iommu` mode the kernel warns on every boot and gives a device DMA
  without an IOMMU only on a machine that has none:
  `libs/iommu/src/tests.rs::only_test_and_no_iommu_mode_give_dma_without_an_iommu_and_only_test_mode_past_one`,
  `kernel/src/lib.rs::no_iommu_mode_gives_dma_only_on_a_machine_without_an_iommu`,
  `scenario boots_the_install_image`.
- The install image does the same, so it installs on a machine without an
  IOMMU, which `sys/machine` reports, and the installer checks the TPM and
  the IOMMU each mode needs:
  `kernel/src/lib.rs::an_install_image_warns_and_gives_dma_without_an_iommu_only_where_there_is_none`,
  `libs/shell/src/disk/tests.rs::the_machine_check_asks_for_a_tpm_and_an_iommu_that_remaps_or_none_for_no_iommu`,
  `scenario boots_the_install_image`.
- A disk is erased only once the person types back what names it, never the
  install image's own; no header of a volume that either copy of its table lists is left
  on it,
  one that could not be cleared leaves the table, to erase it again, and a
  disk is not said to be erased when its table could not be read whole:
  `user/src/disk_parts/erasing/tests.rs::erasing_a_disk_leaves_no_header_of_any_volume_and_an_empty_table`,
  `user/src/disk_parts/erasing/tests.rs::power_lost_at_any_write_keeps_the_table_until_no_header_is_left`,
  `user/src/disk_parts/erasing/tests.rs::no_header_waits_in_the_disks_cache_when_its_table_goes`,
  `user/src/disk_parts/erasing/tests.rs::a_disk_whose_table_is_gone_is_said_to_hold_maybe_a_volume`,
  `user/src/disk_parts/erasing/tests.rs::a_table_that_cannot_be_read_is_never_taken_for_no_table`,
  `user/src/disk_parts/erasing/tests.rs::a_volume_that_only_one_copy_of_the_table_lists_is_erased`,
  `user/src/disk_parts/erasing/tests.rs::a_disk_copied_onto_one_of_another_size_still_lists_its_volume`,
  `user/src/install/tests.rs::a_disk_is_chosen_by_its_name_unless_it_is_the_images_own_or_like_another`,
  `user/src/install_steps/tests.rs::a_disk_is_erased_only_once_the_person_reads_what_goes_and_types_its_end`,
  `scenario boots_the_install_image`.
