# Test mode

Part of the [guarantees](../guarantees.md).

- Test mode starts no `files` or `users` and serves no disk, and its shell
  waits for the report; a normal boot starts them, and a closed boot turns
  every disk off:
  `kernel/src/lib.rs::test_mode_starts_no_files_or_users`,
  `kernel/src/lib.rs::a_closed_boot_leaves_every_disk_off_and_test_mode_serves_none`,
  `scenario shows_every_check_in_selftest`.
- Test mode sends the TPM only commands that read, the reads of the EK
  certificate and of the boot counter, only timed, included, and reports whether that certificate chains to
  the manufacturers' CAs and which CA issued one that does not, never the
  certificate itself:
  `libs/tpm/src/tests.rs::a_report_asks_only_questions_that_read`,
  `libs/tpm/src/genuine/tests.rs::a_certificate_tells_its_point_and_its_issuer`,
  `scenario reads_the_tpm_in_test_mode`; a TPM that stops answering leaves
  the rest of the report whole:
  `scenario reports_a_silent_tpm_in_test_mode`.
- In test mode `xhci`, `nvme`, `ahci` and the virtio `block` show the
  IOMMU blocking a DMA of their device at an address no domain maps; the
  disk drivers start only for that, and make it with what the device writes
  back for one command that moves no disk data (`GET FEATURES`,
  `CHECK POWER MODE`, `VIRTIO_BLK_T_GET_ID`), so nothing touches the disk,
  which stays unchanged; a device no IOMMU serves, whose DMA goes around
  it, or whose IOMMU the kernel's probe saw let a stray DMA through, is
  never even reset;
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
  `scenario sends_no_stray_ahci_dma_without_an_iommu_in_test_mode`,
  `scenario proves_virtio_dma_blocked_in_test_mode`,
  `scenario leaves_virtio_disks_around_the_iommu_off_in_test_mode`.
- Test mode shows that a crashed driver comes back: the `xhci` that serves
  the stick crashes when `selftest` asks for it, and the report says so only
  when it crashed ten times, the kernel started it again after each, its stick
  still held the header of the report saved before every time and no other process was killed; a driver whose stray DMA no IOMMU was seen to
  block is never crashed:
  `libs/report/src/tests.rs::a_crashed_driver_counts_only_once_it_is_back_with_its_stick_and_alone`,
  `libs/report/src/tests.rs::a_driver_crashed_over_and_over_must_come_back_from_every_crash`,
  `libs/report/src/tests.rs::only_a_driver_whose_stray_dma_was_blocked_is_crashed`,
  `scenario shows_every_check_in_selftest`,
  `scenario saves_the_report_without_an_iommu_in_test_mode`.
- Test mode shows that the machine computes the cryptography of a disk's data
  and keys right, over data and keys that are part of the code: known answers,
  and a sealed volume in memory that does not open under another seal key and
  never gives back altered data; signatures are not covered:
  `user/src/vectors.rs::every_known_answer_and_the_sealed_volume_hold`,
  `scenario shows_every_check_in_selftest`.
- Test mode shows the kernel refusing a program that abuses its handles:
  forged, moved, closed and expired ones, wider rights, another kind of
  object, more messages than one sender may queue in a channel, more
  handles in a message than its receiver takes, more than it may hold and writes to memory it sealed; the size of the handle quota and the message, memory and program
  quotas are not tried:
  `scenario shows_every_check_in_selftest`.
- A long test repeats the checks of programs for up to three days, some killed
  and one started again, all taking the memory they may have, and fails when
  a round loses a page or the kernel's heap keeps growing; it runs before any driver or service:
  `kernel/src/soak.rs::a_page_lost_while_the_heap_stays_is_a_leak_and_one_the_heap_took_is_not`,
  `kernel/src/soak.rs::only_a_heap_that_grows_in_every_part_after_the_first_leaks`,
  `kernel/src/lib.rs::a_long_test_that_fails_says_in_which_round_and_keeps_the_log_again`,
  `scenario repeats_the_checks_without_losing_memory_in_a_long_test`.
- A run of boots restarts the machine by itself only in test mode, only with
  the `loop=` option and at most 5,000 times on a stick that keeps what it is
  given, ends when a report cannot be saved and read again, and tells the TPM of
  each restart, so that none counts towards its lockout, or ends when it cannot:
  `kernel/src/lib.rs::a_boot_of_a_run_restarts_the_machine_only_when_selftest_asks`,
  `kernel/src/tpm.rs::only_a_machine_without_a_table_lists_no_tpm`,
  `libs/report/src/boots.rs::a_report_with_absurd_numbers_or_cut_short_never_adds_boots`,
  `scenario boots_over_and_over_in_test_mode`.
- Apart from the `no-iommu` install mode ([Install modes](install-modes.md)),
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
  it named), a process and the programs it launched get at most one audit
  line a second together, and a launched program's end is told to its
  parent alone:
  `kernel/src/process/tests.rs::outside_test_mode_audits_carry_no_chosen_number_and_are_rate_limited`,
  `kernel/src/process/tests.rs::delta_1_a_parent_cannot_write_one_audit_line_per_child_it_runs`,
  `kernel/src/process/tests.rs::outside_test_mode_children_alive_together_share_their_parents_audit_line`,
  `kernel/src/lib.rs::outside_test_mode_a_run_reports_no_number_the_program_chose`,
  `kernel/src/process/tests.rs::outside_test_mode_a_childs_end_is_told_only_to_its_parent`,
  `scenario keeps_the_serial_port_quiet`.
- Outside test mode the image that ships ignores the test boot options, so a written
  ESP cannot make it fault on purpose or run the stress check:
  `kernel/src/lib.rs::test_options_need_test_mode`.
- The image that ships opens no `echo` port, test mode included: it does not
  carry `echo`, and its kernel takes the option only in the `scenarios` build:
  `kernel/src/lib.rs::the_image_that_ships_serves_no_echo_even_in_test_mode`,
  `kernel/src/options.rs::only_the_scenarios_build_serves_echo`.
- Outside test mode the launcher starts none of the test programs of the
  boot archive, only signed programs from disk; the image that ships leaves
  `shout`, `fetch`, `crowd` and `echo` out of the archive:
  `kernel/src/process/tests.rs::outside_test_mode_no_test_program_is_launched`,
  `xtask/src/build.rs::an_image_that_ships_holds_no_program_only_the_scenarios_run`.
- Each `xhci` serves the reports zone on a channel of its own, so no two
  drivers answer on one channel (`selftest` saves to the first channel that
  serves a zone, so a stick on an earlier controller still takes the report):
  `kernel/src/lib.rs::each_xhci_serves_its_own_reports_channel`.
