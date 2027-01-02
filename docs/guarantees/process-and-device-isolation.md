# Process and device isolation

Part of the [guarantees](../guarantees.md).

- A program cannot read the kernel, run privileged instructions or reach
  user pages from the kernel by mistake:
  `xtask/src/scenarios.rs::boots_with`,
  `scenario isolates_user_mode_with_smep_smap_and_umip`,
  `scenario null_dereference_faults`, `scenario stack_overflow_hits_the_guard_page`.
- The kernel never runs with the flags of the program it interrupted: the boot
  check kills a program that faults with the direction and alignment flags
  set, which would turn the kernel's copies around and SMAP off: `xtask/src/scenarios.rs::boots_with`.
- A program finds nothing in the segment registers that another program loaded
  there: a program that loads them all runs twice in
  `xtask/src/scenarios.rs::runs_programs`, sure to meet its own on one CPU.
- A program cannot read the CPU's performance counters on x86_64: the
  kernel clears `CR4.PCE` as it starts each CPU, and the boot check kills a
  program that runs `rdpmc`:
  `kernel/src/lib.rs::start_reports_memory_and_checks_frames`,
  `xtask/src/scenarios.rs::boots_with`.
- A handle is used only with the rights it holds, a copy never widens them,
  a message arrives with the protocol rights of the handle it was sent through
  and an expired handle is revoked:
  `kernel/src/process/proofs.rs::check_grants_only_held_rights`,
  `kernel/src/process/proofs.rs::duplicate_never_widens_rights_or_passes_the_limit`,
  `kernel/src/process/proofs.rs::narrow_never_widens_rights_or_changes_the_object`,
  `kernel/src/process/proofs.rs::expire_removes_exactly_the_handles_past_their_deadline`,
  `kernel/src/process/proofs.rs::a_handle_that_debugs_is_never_copied_or_moved`,
  `kernel/src/process/tests.rs::a_right_to_debug_a_process_is_neither_asked_for_nor_passed_on`,
  `kernel/src/process/tests.rs::duplicates_only_narrow_rights_and_denials_are_audited`,
  `kernel/src/process/tests.rs::a_handle_without_the_duplicate_right_is_not_copied`,
  `kernel/src/process/tests.rs::a_channel_end_is_never_copied_whatever_its_rights`,
  `kernel/src/process/tests.rs::each_message_brings_the_protocol_rights_its_handle_had`,
  `kernel/src/process/tests.rs::a_narrowed_handle_keeps_its_rights_when_it_moves_and_never_outlives_its_end`,
  `kernel/src/process/tests.rs::expired_handles_are_revoked_and_release_their_objects`,
  `kernel/src/process/tests.rs::duplicates_never_outlive_the_handle_they_come_from`.
- A message takes all its handles or none, those on their way stay in the
  quota of who sent them, and one the receiver has no room for can be
  dropped:
  `kernel/src/process/tests/many_handles.rs::a_refused_message_leaves_every_handle_with_its_sender`,
  `kernel/src/process/tests/many_handles.rs::handles_on_their_way_count_in_the_senders_quota_until_received_or_discarded`,
  `kernel/src/process/tests/many_handles.rs::handles_an_ended_child_left_on_their_way_stay_charged_to_its_parent`,
  `kernel/src/process/tests/many_handles.rs::a_receiver_without_room_loses_nothing_and_discards_to_go_on`.
- Memory its maker sealed is never written again, by anyone, and is sealed
  only while nobody has it mapped to write; who receives memory can demand
  that:
  `kernel/src/process/tests/sealed.rs::sealed_memory_is_never_written_again`,
  `kernel/src/process/tests/sealed.rs::memory_someone_still_writes_is_not_sealed`,
  `kernel/src/process/tests/sealed.rs::only_who_made_the_memory_seals_it_with_the_write_right`,
  `kernel/src/process/tests/sealed.rs::a_receiver_that_demands_a_seal_gets_no_less`.
- Who receives on a channel sets the most handles a message to it may bring,
  and one with more is refused when it is sent, so no client fills a server's
  handles:
  `kernel/src/process/tests/many_handles.rs::a_receiver_that_takes_fewer_handles_never_sees_more`,
  `kernel/src/process/tests/many_handles.rs::only_who_receives_sets_a_limit_and_for_its_own_end_alone`.
- A peer that reads slowly holds at most 16 of a sender's messages, so
  the sender's other channels and the quota it lends its programs keep
  working, and a sender that floods an end shared with others leaves them
  their room; a service that lends no messages, with at most half as many
  channels as its quota (one it closed counts until it is read), has a message
  for each, however many of them read nothing; only a sender out of its whole
  quota is pushed back everywhere:
  `kernel/src/process/tests/unread_answers.rs::clients_that_read_nothing_leave_a_service_a_message_for_each_channel`,
  `kernel/src/process/tests.rs::a_full_channel_pushes_back_and_leaves_the_senders_quota_to_its_other_channels`,
  `kernel/src/process/tests.rs::a_sender_flooding_a_shared_end_leaves_the_other_senders_their_room`,
  `kernel/src/process/tests.rs::a_sender_out_of_quota_is_pushed_back_on_every_channel`.
- Two program lifecycles give back what they take: after 16 warm-up rounds
  and 144 more of a file written by the shell and mapped into `shout`, and a
  directory made and removed, every process left holds the handles it held
  before them, and the kernel's free memory is within 1 KiB per round of it,
  so a page kept per round fails:
  `scenario gives_back_what_every_lifecycle_takes`. Programs that use the
  network give back the same way: after 16 warm-up runs of a program that
  looks a name up and connects to it, and a warm-up of one that holds as
  many channels to the network service, each with a lane, as it serves and more, 624 more runs of the first and
  another of the second, in test mode,
  where QEMU's card reaches the network:
  `scenario uses_the_network_in_test_mode`. The file service answers
  the same requests over and over in the memory it took for the first: `libs/serve/tests/steady.rs::files_answer_the_same_requests_forever_in_the_memory_of_the_first`.
- No ambient authority: a program gets only the handles it is given, a bad
  handle, address or call is an error, and devices are reached only through
  their rights; the calls that work without a handle are a closed list
  (`call::WITHOUT_HANDLE`):
  `kernel/src/process/tests.rs::only_the_listed_calls_work_without_a_handle`,
  `kernel/src/process/tests.rs::launched_programs_receive_the_handles_they_are_given`,
  `kernel/src/process/tests.rs::bad_handles_addresses_calls_and_objects_are_errors`,
  `kernel/src/process/tests.rs::devices_are_reached_only_through_their_rights`,
  `kernel/src/process/tests.rs::reads_the_boot_log_only_through_a_log_handle_with_the_read_right`,
  `kernel/src/process/fuzz.rs::random_system_calls_never_panic_or_leak`.
- Bus mastering is off on every endpoint but those that need it:
  `kernel/src/tests/pci_tests.rs::bus_mastering_stops_on_endpoints_except_the_iommu_old_usb_and_a_shown_display`,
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
- Every IOMMU unit that starts blocks DMA from the loader on (except one that
  serves only the display, if the boot framebuffer is shown), and a device reaches only
  the pages mapped for it:
  `xtask/src/scenarios.rs::isolation_holds`,
  `libs/iommu/src/tests.rs::an_enabled_unit_blocks_devices_until_they_are_attached`,
  `libs/iommu/src/tests.rs::devices_reach_only_the_pages_mapped_for_them`,
  `libs/iommu/src/amd/tests.rs::devices_are_blocked_until_attached_and_reach_only_their_pages`,
  `libs/iommu/src/amd/tests.rs::an_exclusion_range_the_firmware_left_on_opens_no_memory`,
  `libs/iommu/src/amd/tests.rs::an_adopted_unit_that_stops_answering_keeps_blocking`,
  `libs/adkos/src/tests.rs::dma_stays_inside_its_pages`,
  `scenario isolates_device_dma_with_an_iommu`,
  `scenario isolates_device_dma_with_an_amd_iommu`.
- DMA buffers are whole frames that overlap neither each other, the kernel
  image nor the allocator's own map, so two buffers, however small, never
  share a frame:
  `kernel/src/memory.rs::small_runs_for_two_owners_never_share_a_frame`,
  `kernel/src/memory.rs::allocated_frames_are_unique_usable_and_exhaust_memory`,
  `kernel/src/memory.rs::contiguous_runs_are_free_aligned_and_taken_whole`.
- Only a device isolated by an IOMMU with interrupt remapping gets DMA:
  `kernel/src/lib.rs::only_devices_isolated_by_an_iommu_get_dma`,
  `libs/iommu/src/amd/tests.rs::only_remapped_vectors_reach_the_processor`,
  `libs/iommu/src/tests.rs::interrupts_are_remapped_through_the_invalidation_queue`,
  `scenario refuses_dma_without_interrupt_remapping`,
  `scenario refuses_dma_without_an_iommu`,
  `scenario stops_on_a_pci_segment_other_than_0`.
- A driver of the network card that crashes takes nothing but packets with it:
  the kernel starts it again, and the network service, which holds no
  hardware, keeps its address and its open connections, three times over:
  `scenario keeps_connections_when_the_card_driver_restarts`. Programs that
  read none of their answers leave it a message for the driver:
  `scenario uses_the_network_in_test_mode`.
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
  `user/src/virtio/tests.rs::a_virtio_layout_lies_in_the_common_configuration_s_bar_and_registers`.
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
- A device the firmware left active writes nothing before its driver takes
  DMA memory; that each driver stops its device before that is only reviewed
  ([Known debt](../debt.md#known-debt)):
  `scenario stops_a_device_the_firmware_left_active`.
- Where no IOMMU holds a device back, its killed driver keeps its frames until
  reboot, so what the device still writes reaches no memory given out since:
  `scenario keeps_late_dma_out_of_new_memory_without_an_iommu`. Behind an
  IOMMU no frames are kept, and the driver started again gets none of the
  dead one's bus addresses, so the late write reaches no memory:
  `scenario keeps_no_frames_of_a_driver_killed_behind_an_iommu`,
  `scenario keeps_late_dma_out_of_new_memory_behind_an_iommu`,
  `libs/iommu/src/bus.rs::a_device_never_gets_an_address_twice_and_devices_count_apart`.
- A driver whose device an IOMMU holds back never learns the physical address
  of its memory: it gets bus addresses of the device's own domain, which are
  addresses of memory, so that no bridge takes them for another device's
  registers:
  `scenario keeps_late_dma_out_of_new_memory_behind_an_iommu`,
  `libs/iommu/src/bus.rs::addresses_come_from_the_longest_memory_below_4_gib`,
  `libs/iommu/src/bus.rs::the_first_mib_is_never_given`.
- A frame a program gives back, or leaves when it ends, is wiped before it is
  free, and again before another program gets it:
  `scenario wipes_the_memory_of_a_program_that_ended`.
- No device gets address translation services:
  `libs/iommu/src/tests.rs::context_entries_accept_untranslated_requests_only`,
  `libs/iommu/src/amd/tests.rs::device_entries_leave_ats_off`.
- ACS is turned on wherever it is offered, up to the limit below for each root
  port, devices that can reach each other without the IOMMU share a group, and
  only one device of a group gets DMA:
  `kernel/src/topology/tests.rs::acs_isolation_is_turned_on_and_its_bypasses_off_whatever_the_firmware_left`,
  `kernel/src/topology/tests.rs::a_function_whose_redirect_bypass_stays_on_does_not_isolate`,
  `kernel/src/topology/tests.rs::the_enhanced_controls_are_set_where_offered_whatever_the_firmware_left`,
  `kernel/src/topology/tests.rs::a_port_that_offers_to_block_io_requests_and_does_not_never_isolates`,
  `kernel/src/topology/tests.rs::without_acs_devices_behind_one_root_slot_share_a_group`,
  `kernel/src/topology/tests.rs::a_root_port_without_acs_reaches_what_is_below_the_other_ports_of_its_slot`,
  `kernel/src/topology/tests.rs::a_function_without_acs_beside_an_upstream_port_reaches_what_is_below_it`,
  `kernel/src/topology/tests.rs::only_one_device_of_a_group_is_alone`,
  `kernel/src/topology/tests.rs::requests_through_bridges_take_the_ids_linux_would_alias`.
- A device whose DMA can carry another requester ID, a bridge's or on AMD-Vi
  one the IVRS table lists, has that ID in its own domain, and no other
  device gets a domain under it:
  `libs/iommu/src/tests.rs::bridge_aliases_share_the_device_domain_and_are_cleared_with_it`,
  `libs/iommu/src/amd/tests.rs::aliases_share_the_device_domain_and_are_cleared_with_it`,
  `libs/acpi/src/tests.rs::amd_units_list_their_device_ranges_once`.
- A device behind a port that poses as a PCI bridge takes no DMA from a
  device behind another root port, and splits no group and drops no alias of
  devices that are not behind it:
  `kernel/src/topology/tests.rs::a_device_posing_as_a_bridge_cannot_deny_dma_to_another_port`,
  `kernel/src/topology/tests.rs::a_forged_bridge_to_a_second_root_bus_drops_no_alias`,
  `kernel/src/topology/tests.rs::no_forged_bridge_splits_a_group_or_drops_an_alias`,
  `kernel/src/topology/tests.rs::two_forged_bridges_cannot_make_a_true_one_look_out_of_place`.
- A switch that shows as many functions as PCI can address does not stall the
  boot while its groups are worked out:
  `kernel/src/topology/tests.rs::a_switch_that_fills_every_bus_is_grouped_without_walking_it_for_each_function`.
- Capability lists that loop on every function of a switch are walked only up
  to a limit for its root port; past it a function counts as one that does
  not isolate, and where the firmware lists the root buses no function
  outside the port is affected:
  `kernel/src/topology/tests.rs::lists_that_loop_on_every_function_of_a_switch_are_walked_at_most_the_port_s_limit`,
  `kernel/src/topology/tests.rs::functions_past_the_port_s_limit_do_not_isolate_and_those_within_it_do`,
  `kernel/src/topology/tests.rs::a_bridge_past_the_port_s_limit_counts_as_conventional`,
  `kernel/src/topology/tests.rs::a_bridge_below_a_port_spends_its_limit_and_gets_none_of_its_own`.

- Planned: with hot plug, a device plugged in while the session is locked
  stays in a blocked domain with no driver until the session is unlocked, a
  row of [Known debt](../debt.md#known-debt).
- Page tables and IOMMU tables lie in a physical zone of their own, and no
  frame a program or a device can write lies within the guard distance of
  that zone, of the maps of free memory or of the memory the loader leaves
  the kernel, the initrd included. One program cannot use up the tables of
  the rest. What the guard assumes about the DRAM is in [the kernel](../boot/kernel.md#physical-memory-zones):
  `kernel/src/zones.rs::no_program_frame_is_ever_within_the_guard_of_a_table`,
  `fuzz boot_handoff`,
  `kernel/src/zones.rs::freed_frames_go_back_to_the_zone_they_came_from`,
  `kernel/src/zones.rs::an_empty_table_zone_refuses_tables_and_takes_nothing_else`,
  `kernel/src/process/tests/quotas.rs::a_program_at_its_table_share_is_refused_and_the_others_are_not`.
- Planned: memory encryption where the firmware offers it, a row of
  [Known debt](../debt.md#known-debt).
