# Install modes

Part of the [guarantees](../guarantees.md).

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
- A TPM that may be a chip of its own seals a new disk in `strict` only
  once its endorsement key's certificate chains to a manufacturer's CA,
  checked with proved code; `no-iommu` seals with a warning that says why
  the TPM is unproven:
  `user/src/tpm.rs::strict_seals_only_with_a_proven_certificate`,
  `user/src/tpm.rs::no_iommu_seals_with_a_warning_without_a_proven_certificate`,
  `scenario keeps_users_encrypted_with_a_tpm`,
  `scenario refuses_a_tpm_chip_without_its_certificate`,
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
