# Limits of the base

Part of the [foundations](FOUNDATIONS.md). Every piece of the base declares
its limits here, in one place: how many processes, channels, queued
messages, handles, mappings, entries or bytes it takes. The constant in the
code is the limit; this table names it and the tests that push it.

Each limit has tests that drive it to the limit, to ten times the limit and
to absurd values: millions, and the largest value of the type. At the limit
the piece works. Above it the piece does not have to work, but it must fail
cleanly: a clear error, no hang, no growth without bound, no effect on other
processes, and it works again once the load falls. Tests that take long
(millions of operations) are `#[ignore]`d and named `extreme_*`; they run in
the nightly pass.

`cargo xtask limits-mutants`, also nightly, checks that a row's tests see
the limit being broken: it makes the code (not the tests) use twice each
tested limit in turn, and fails unless the row's host tests then fail or a
compile-time check refuses the build. A pull request runs it too
(`limits-mutants --since`), for the rows it adds or changes and the rows
whose constant or tests are in a file it touches, or whose constant a
source file it touches names, so a limit whose tests do not see it is found
before the change merges. Of a file generated from the IDL, or one where only
test functions change, only the items that changed count.

`cargo xtask limits`, part of `ci-fast`, fails when:

- a constant of `kernel`, `core`, `libs`, `user` or `boot` whose name marks
  a limit (`MAX_*`, `*_MAX`, `*LIMIT*`, `*_DEPTH`, `*CAPACITY`) is neither in
  a table nor under [Not limits](#not-limits);
- a listed constant does not exist;
- a named test does not exist, does not use its constant, or none of a
  row's tests reaches an absurd value: a type's `MAX`, or a count in
  millions written as `1_000_000`;
- with `--since <rev>`, as on every pull request and in the merge queue, a
  row is marked `Not tested yet` that was not already so at the merge base
  with `<rev>`: a new limit comes with its extreme tests, and a tested one
  keeps them. A renamed constant counts as new, and so does a moved one,
  unless its file was renamed or split into modules: then it takes the
  place, one for one, of a constant of its name gone from the same directory
  or one above it. The run prints how many rows are still so marked.

A limit under another name is added by hand. Tests are named as in
[the guarantees](guarantees.md): `path::function`, `scenario name` or
`fuzz name`. A row without its extreme tests says `Not tested yet`, and
counts in [Known debt](debt.md#known-debt).


## Kernel: memory, processes and handles

| Limit | Constant | Tests |
| --- | --- | --- |
| Pages no charge may take, kept for the kernel itself | `kernel/src/process.rs::RESERVE_PAGES` | `kernel/src/process/tests/quotas.rs::the_free_memory_reserve_holds_against_every_charge_ten_times_over`, `kernel/src/process/tests/quotas.rs::extreme_a_million_requests_at_the_reserve_take_nothing` |
| Bytes of the table zone, which holds every page table and IOMMU table, unless one part in 128 of the memory is more | `kernel/src/zones.rs::TABLES_MAX` | `kernel/src/zones.rs::the_zone_and_its_guards_grow_with_the_memory` |
| The least bytes of the table zone, unless the memory lies in small pieces | `kernel/src/zones.rs::TABLES_LEAST` | `kernel/src/zones.rs::the_zone_and_its_guards_grow_with_the_memory` |
| The most bytes of guard on each side of the table zone and of the memory the loader leaves the kernel | `kernel/src/zones.rs::GUARD_MAX` | `kernel/src/zones.rs::the_zone_and_its_guards_grow_with_the_memory` |
| The least bytes of that guard | `kernel/src/zones.rs::GUARD_LEAST` | `kernel/src/zones.rs::the_zone_and_its_guards_grow_with_the_memory` |
| Page tables lent to no process, kept for the kernel's own | `kernel/src/process.rs::RESERVE_TABLES` | `kernel/src/shares.rs::boot_services_split_the_table_zone_past_the_reserve` |
| Page tables each boot service gets before the rest are split by weight | `kernel/src/shares.rs::SERVICE_TABLES` | `kernel/src/shares.rs::boot_services_split_the_table_zone_past_the_reserve` |
| The least page tables lent to a program, or its launch is refused | `kernel/src/process.rs::LEAST_TABLES` | `kernel/src/process/tests/quotas.rs::a_launch_needs_the_least_tables_whatever_the_share`, `kernel/src/process/tests/quotas.rs::a_program_at_its_table_share_is_refused_and_the_others_are_not` |
| The most page tables a program is lent past its part of its parent's | `kernel/src/process/launch.rs::MOST_SMALL_TABLES` | `kernel/src/process/tests/quotas.rs::a_small_program_is_lent_more_than_its_part_of_the_tables` |
| The share of its launcher's pages left, and of the free memory, that a program launched without a quota gets: one in this many | `kernel/src/process.rs::LAUNCH_SHARE` | `kernel/src/process/tests/launch_limits.rs::a_launcher_in_a_loop_takes_no_more_than_its_share`, `kernel/src/process/tests/launch_limits.rs::a_launch_without_a_quota_leaves_a_small_launcher_most_of_its_pages`, `kernel/src/process/tests/launch_limits.rs::quotas_one_over_ten_times_over_or_of_u64_max_are_refused`, `kernel/src/process/tests/launch_limits.rs::children_relaunched_ten_times_the_program_quota_leave_the_launcher_whole`, `kernel/src/process/tests/launch_limits.rs::extreme_a_million_launches_take_no_more_than_the_share`, `kernel/src/process/tests/launch_limits.rs::extreme_a_million_children_relaunched_leave_the_launcher_whole` |
| Handles one process holds, whatever its quota | `kernel/src/process/handles.rs::MAX_HANDLES` | `kernel/src/process/handles.rs::a_quota_past_max_handles_gives_max_handles` |
| Events one `collect` writes | `libs/abi/src/lib.rs::MAX_EVENTS` | `kernel/src/process/tests/waits.rs::a_full_set_reports_in_the_order_things_came_and_leaves_none_behind` |
| Registrations of one process that watch one source; one more is `NoMemory` | `libs/abi/src/lib.rs::MAX_WATCHES` | `kernel/src/process/tests/waits.rs::a_source_is_watched_by_few_registrations_of_each_process` |
| Processes alive at once, the largest process id plus one | `kernel/src/process/processes.rs::MAX_PROCESSES` | `kernel/src/process/processes.rs::a_full_table_refuses_ten_times_as_many_and_takes_a_freed_id` |
| Bytes of options a caller passes by pointer (`Launch`, `DmaOptions`), their size word included | `libs/abi/src/lib.rs::MAX_OPTIONS` | `libs/abi/src/tests.rs::launch_option_sizes_past_the_limit_or_not_whole_words_are_refused`, `kernel/src/process/tests.rs::launch_options_carry_their_size_and_zero_anything_newer` |
| Bytes of one heap allocation | `libs/abi/src/lib.rs::MAX_ALLOCATION` | `kernel/src/process/tests/quotas.rs::allocations_over_the_largest_are_refused_whatever_the_free_memory` |
| Bytes of one shared memory object | `libs/abi/src/lib.rs::MAX_SHARED` | `kernel/src/process/tests/quotas.rs::shared_memory_over_the_largest_is_refused_whatever_the_free_memory` |
| Shared mappings one process holds | `libs/abi/src/lib.rs::MAX_MAPPINGS` | `kernel/src/process/tests/quotas.rs::ten_times_the_mappings_leave_the_limit_and_one_unmapped_makes_room`, `kernel/src/process/tests/quotas.rs::extreme_a_million_mappings_never_pass_the_limit` |
| Bytes of one DMA buffer | `libs/abi/src/lib.rs::MAX_DMA` | `libs/abi/src/tests.rs::dma_options_round_trip_and_take_only_the_sizes_there_are`, `kernel/src/process/tests/quotas.rs::dma_buffers_over_the_largest_are_refused`, `kernel/src/process/tests/quotas.rs::dma_options_refused_charge_nothing` |
| Bytes of one large DMA buffer, the one size past that | `libs/abi/src/lib.rs::LARGE_DMA` | `libs/abi/src/tests.rs::dma_options_round_trip_and_take_only_the_sizes_there_are`, `kernel/src/process/tests/quotas.rs::dma_buffers_over_the_largest_are_refused`, `kernel/src/process/tests/quotas.rs::dma_options_refused_charge_nothing` |
| Bytes of a program image a launch accepts | `libs/abi/src/lib.rs::MAX_IMAGE` | `kernel/src/process/tests/launch_limits.rs::a_signed_image_of_max_image_bytes_launches`, `kernel/src/process/tests/launch_limits.rs::a_signed_image_one_byte_over_max_image_is_refused_unread`, `kernel/src/process/tests/launch_limits.rs::images_ten_times_max_image_and_of_u64_max_bytes_are_refused_unread` |
| Bytes of a signed program: the image and its signature | `kernel/src/process/launch.rs::MAX_SIGNED_IMAGE` | `kernel/src/process/tests/launch_limits.rs::a_signed_image_of_max_image_bytes_launches`, `kernel/src/process/tests/launch_limits.rs::signed_images_past_max_signed_image_are_refused_unread`, `kernel/src/process/tests/launch_limits.rs::images_ten_times_max_image_and_of_u64_max_bytes_are_refused_unread` |
| Bytes of a third party's program: the image and its hash | `kernel/src/process/launch.rs::MAX_ENDORSED_IMAGE` | `kernel/src/process/tests/endorsed.rs::an_image_of_max_image_bytes_starts_and_one_byte_more_does_not`, `kernel/src/process/tests/endorsed.rs::a_length_without_an_image_or_past_the_memory_is_refused` |
| Program headers of one ELF image | `libs/elf/src/lib.rs::MAX_PROGRAM_HEADERS` | `libs/elf/src/tests.rs::accepts_exactly_the_bound_of_program_headers` |
| Bytes of one file the initrd writer accepts, what a ustar size field holds | `libs/initrd/src/lib.rs::MAX_SIZE` | `libs/initrd/src/tests.rs::sizes_up_to_eleven_octal_digits_fit` |
| Bytes of a user program's image in its address space | `core/src/user.rs::MAX_IMAGE` | Not tested yet |
| Bytes of entropy in one request | `kernel/src/random.rs::MAX_REQUEST` | `kernel/src/process/tests/entropy.rs::entropy_requests_far_over_the_largest_are_refused_and_the_largest_still_works` |
| Pages of the TPM's command buffer | `kernel/src/tpm.rs::MAX_BUFFER_PAGES` | `kernel/src/tpm.rs::buffers_far_over_the_largest_are_refused` |
| Processors the kernel brings up, the boot processor included; the rest the firmware lists stay off | `kernel/src/cores.rs::MAX_CPUS` | `kernel/src/cores.rs::processors_up_to_max_cpus_all_start`, `kernel/src/cores.rs::processors_past_max_cpus_stay_off`, `kernel/src/cores.rs::millions_of_processors_start_only_max_cpus`, `kernel/src/cores.rs::processors_the_kernel_cannot_wake_leave_room_for_others` |
| Block devices the kernel hands to drivers; the rest are left undriven | `kernel/src/lib.rs::MAX_BLOCKS` | `kernel/src/lib.rs::disks_up_to_max_blocks_are_all_driven`, `kernel/src/lib.rs::disks_past_max_blocks_are_left_undriven`, `kernel/src/lib.rs::millions_of_listed_disks_drive_only_max_blocks` |
| PCI capabilities walked in one device's list | `kernel/src/pci.rs::MAX_CAPABILITIES` | `kernel/src/pci.rs::a_capability_list_that_loops_is_walked_at_most_its_limit` |
| PCI capabilities walked to read a switch's topology | `kernel/src/topology.rs::MAX_CAPABILITIES` | `kernel/src/topology/tests.rs::a_capability_list_that_loops_is_walked_at_most_its_limit` |
| Resource descriptors read from one PCI root bridge | `libs/acpi/src/resources.rs::MAX_DESCRIPTORS` | `libs/acpi/src/resources.rs::a_list_of_max_descriptors_is_read_and_a_longer_one_is_not` |
| PCI Express extended capabilities walked | `kernel/src/topology.rs::MAX_EXTENDED` | `kernel/src/topology/tests.rs::an_extended_capability_list_that_loops_is_walked_at_most_its_limit` |
| PCI capabilities walked on all the functions below one root port; those past it do not isolate | `kernel/src/topology.rs::MAX_WALKED` | `kernel/src/topology/tests.rs::lists_that_loop_on_every_function_of_a_switch_are_walked_at_most_the_port_s_limit`, `kernel/src/topology/tests.rs::functions_past_the_port_s_limit_do_not_isolate_and_those_within_it_do` |
| Highest device address an AMD IOMMU domain maps | `libs/iommu/src/amd.rs::LIMIT` | `libs/iommu/src/amd/tests/limits.rs::a_mapping_may_end_at_the_limit_but_not_pass_it`, `libs/iommu/src/amd/tests/limits.rs::mappings_ten_times_past_the_limit_or_wrapping_are_refused` |

## Kernel: channels and messages

| Limit | Constant | Tests |
| --- | --- | --- |
| Messages one sender keeps queued in one direction of a channel | `libs/abi/src/lib.rs::CHANNEL_DEPTH` | `kernel/src/process/tests/extreme.rs::a_channel_flooded_ten_times_over_its_depth_fails_cleanly_and_recovers`, `kernel/src/process/tests/extreme.rs::a_sender_with_an_unbounded_quota_still_queues_only_the_channel_depth`, `kernel/src/process/tests/extreme.rs::extreme_millions_of_floods_never_grow_a_channel` |
| Bytes of one message, header included | `libs/abi/src/lib.rs::MAX_MESSAGE` | `kernel/src/process/tests/extreme.rs::messages_far_over_the_largest_are_refused_without_charge` |
| Bytes of one message as the wire format encodes it | `libs/wire/src/lib.rs::MAX_MESSAGE` | `libs/wire/tests/limits.rs::a_message_fills_max_message_and_one_byte_more_is_refused`, `libs/wire/tests/limits.rs::a_message_ten_times_max_message_is_refused_and_decodes_as_nothing` |
| Handles the kernel moves in one message | `libs/abi/src/lib.rs::MAX_MESSAGE_HANDLES` | `kernel/src/process/tests/many_handles.rs::a_message_carries_up_to_sixteen_handles_in_order`, `kernel/src/process/tests/many_handles.rs::a_word_far_past_sixteen_handles_or_with_a_reserved_bit_is_refused`, `kernel/src/process/tests/many_handles.rs::only_who_receives_sets_a_limit_and_for_its_own_end_alone` |
| Handles carried in one message as the wire format encodes it | `libs/wire/src/lib.rs::MAX_HANDLES` | `libs/wire/tests/limits.rs::a_message_carries_max_handles_and_ten_times_over_is_refused`, `libs/wire/tests/limits.rs::a_handle_past_max_handles_writes_nothing`, `libs/wire/tests/limits.rs::decoders_refuse_ten_times_max_handles_and_indices_of_u32_max` |
| Bytes of the name of a third-party protocol in its `hello` | `libs/wire/src/lib.rs::MAX_PROTOCOL_NAME` | `libs/wire/src/tests.rs::a_hello_takes_a_name_up_to_the_limit_and_refuses_longer_ones` |

## Boot and trust

| Limit | Constant | Tests |
| --- | --- | --- |
| Entries of a staged update's header | `libs/secure-boot/src/staging.rs::MAX_ENTRIES` | `libs/secure-boot/tests/limits.rs::a_header_holds_max_entries_payloads`, `libs/secure-boot/tests/limits.rs::ten_times_max_entries_payloads_are_not_staged`, `libs/secure-boot/tests/limits.rs::a_header_claiming_up_to_u8_max_entries_is_refused`, `libs/secure-boot/tests/limits.rs::extreme_a_million_payloads_are_refused_before_any_is_read` |
| Bytes of a staged payload | `libs/secure-boot/src/staging.rs::MAX_PAYLOAD` | `libs/secure-boot/tests/limits.rs::a_payload_of_max_payload_bytes_is_staged_and_read_back`, `libs/secure-boot/tests/limits.rs::a_header_claiming_up_to_u32_max_payload_bytes_is_refused`, `libs/secure-boot/tests/limits.rs::extreme_ten_times_max_payload_bytes_are_not_staged` |
| Bytes of the TPM event log handed to the kernel | `libs/bootinfo/src/lib.rs::MAX_EVENT_LOG` | `libs/bootinfo/tests/limits.rs::an_event_log_entry_of_max_event_log_bytes_is_sized`, `libs/bootinfo/tests/limits.rs::entries_claiming_ten_times_max_event_log_or_u32_max_bytes_are_refused_unread`, `libs/bootinfo/tests/limits.rs::an_event_log_span_beyond_max_event_log_is_not_handed_over` |
| Bytes of the Devicetree blob handed to the kernel | `libs/bootinfo/src/lib.rs::MAX_DEVICETREE` | `libs/bootinfo/tests/limits.rs::a_devicetree_beyond_max_devicetree_is_neither_copied_nor_handed_over`, `libs/bootinfo/src/lib.rs::only_a_devicetree_header_with_a_size_in_bounds_gives_its_size` |
| Virtio devices on memory-mapped registers the kernel reads from a Devicetree | `kernel/src/devicetree.rs::MAX_VIRTIO_MMIO` | `kernel/tests/devicetree.rs::keeps_max_virtio_mmio_devices`, `kernel/tests/devicetree.rs::counts_ten_times_max_virtio_mmio_devices_without_keeping_them`, `kernel/tests/devicetree.rs::extreme_a_million_virtio_devices_are_counted_in_bounded_memory` |
| Levels of nodes in a Devicetree the kernel reads | `kernel/src/devicetree.rs::MAX_NESTING` | `kernel/tests/devicetree.rs::reads_a_blob_nested_max_nesting_deep`, `kernel/tests/devicetree.rs::refuses_a_blob_nested_ten_times_max_nesting_or_a_million_deep` |
| Bytes of an alias name a Devicetree's `stdout-path` gives the kernel | `kernel/src/devicetree.rs::MAX_ALIAS` | `kernel/tests/devicetree.rs::follows_an_alias_max_alias_long`, `kernel/tests/devicetree.rs::takes_no_uart_through_an_alias_ten_times_max_alias_or_a_million_long` |
| Bytes of the loader the kernel accepts | `libs/bootinfo/src/lib.rs::MAX_LOADER` | `libs/bootinfo/tests/limits.rs::a_loader_span_beyond_max_loader_is_not_handed_over` |
| Digests in one event log entry | `libs/bootinfo/src/lib.rs::MAX_DIGESTS` | `libs/bootinfo/src/limits_tests.rs::an_entry_with_max_digests_digests_is_sized`, `libs/bootinfo/src/limits_tests.rs::entries_claiming_ten_times_max_digests_or_u32_max_are_refused_unread` |
| Bytes of the framebuffer the boot screen maps | `libs/bootinfo/src/lib.rs::MAX_FRAMEBUFFER` | Not tested yet |
| Bytes of a device path the loader follows | `libs/gpt/src/device_path.rs::MAX_LEN` | Not tested yet |
| Entries of a partition table | `libs/gpt/src/lib.rs::MAX_ENTRIES` | `libs/gpt/tests/limits.rs::a_table_of_max_entries_bytes_parses_and_loads`, `libs/gpt/tests/limits.rs::ten_times_max_entries_bytes_are_neither_sealed_nor_parsed`, `libs/gpt/tests/limits.rs::a_header_claiming_u32_max_entries_is_refused_and_the_backup_loads`, `libs/gpt/tests/limits.rs::a_buffer_short_of_two_tables_of_max_entries_loads_nothing` |
| Boot slots the loader tries | `boot/src/slots.rs::MAX_SLOTS` | Not tested yet |
| xHCI capabilities the loader walks | `boot/src/usb.rs::MAX_CAPABILITIES` | Not tested yet |
| Bytes of the name of an event the loader measures | `boot/src/uefi.rs::MAX_EVENT_NAME` | Not tested yet |
| Bytes of the firmware's boot times read | `libs/acpi/src/fpdt.rs::MAX_BOOT_TABLE` | `libs/acpi/src/tests/fpdt.rs::a_boot_table_is_read_only_to_max_boot_table` |
| I/O APICs read from the ACPI tables | `libs/acpi/src/lib.rs::MAX_IO_APICS` | `libs/acpi/tests/limits.rs::max_io_apics_are_all_kept`, `libs/acpi/tests/limits.rs::ten_times_max_io_apics_keep_the_first_and_count_them_all`, `libs/acpi/tests/limits.rs::a_madt_claiming_u32_max_bytes_is_unreadable`, `libs/acpi/tests/limits.rs::io_apic_entries_of_u8_max_bytes_are_counted_without_reading_past_them`, `libs/acpi/tests/limits.rs::extreme_a_million_io_apics_keep_the_first_and_count_them_all` |
| Bytes of an SMBIOS table read | `libs/acpi/src/smbios.rs::MAX_TABLE` | `libs/acpi/src/smbios/limits_tests.rs::a_table_of_max_table_bytes_is_read_whole`, `libs/acpi/src/smbios/limits_tests.rs::ten_times_max_table_bytes_are_read_only_to_the_limit`, `libs/acpi/src/smbios/limits_tests.rs::a_table_claiming_u32_max_bytes_is_read_only_to_max_table`, `libs/acpi/src/smbios/limits_tests.rs::names_from_string_u8_max_of_u8_max_long_strings_are_cut_at_max_name` |
| Bytes of an SMBIOS name kept | `libs/acpi/src/smbios.rs::MAX_NAME` | `libs/acpi/src/smbios/limits_tests.rs::a_name_of_max_name_bytes_is_kept_whole`, `libs/acpi/src/smbios/limits_tests.rs::a_name_of_ten_times_max_name_bytes_is_cut_at_the_limit`, `libs/acpi/src/smbios/limits_tests.rs::names_from_string_u8_max_of_u8_max_long_strings_are_cut_at_max_name` |
| ECAM regions of PCI segment 0 kept | `libs/acpi/src/lib.rs::MAX_SEGMENT_ZERO_REGIONS` | `libs/acpi/src/tests.rs::a_table_with_a_region_for_every_bus_keeps_only_the_first` |
| Bytes of an endorsement key certificate read from the TPM | `libs/tpm/src/certificate.rs::MAX_SIZE` | `libs/tpm/src/certificate/tests.rs::the_read_buffer_is_at_least_one_byte_and_at_most_the_largest_certificate`, `libs/tpm/src/certificate/tests.rs::the_stored_size_is_read_only_from_a_written_index_of_a_sane_size` |
| Intermediate CAs between an endorsement key certificate and its root | `libs/tpm/src/genuine.rs::MAX_INTERMEDIATES` | Not tested yet |

## Secrets and users

| Limit | Constant | Tests |
| --- | --- | --- |
| Bytes of a volume's header | `libs/vault/src/header.rs::MAX_HEADER` | `libs/vault/tests/header_limits.rs::a_header_stops_at_max_header` |
| Password slots one unlock of a volume tries | `libs/vault/src/header/slots.rs::MAX_TRIES` | `libs/vault/tests/header_limits.rs::an_unlock_tries_max_tries_slots_and_no_more` |
| TPM slots of a volume | `libs/vault/src/header/records.rs::MAX_TPM_SLOTS` | `libs/vault/tests/header_limits.rs::a_header_holds_max_tpm_slots_and_no_more` |
| Longest wait after wrong passwords, in milliseconds | `libs/vault/src/attempts.rs::MAX_DELAY` | `libs/vault/src/attempts/limits.rs::the_wait_stops_at_max_delay_whatever_the_count`, `libs/vault/src/attempts/limits.rs::a_clock_near_its_end_waits_without_overflowing`, `libs/vault/src/attempts/limits.rs::a_million_failures_keep_only_kept_names_and_no_wait_ends_early` |
| Anchors of the disk in the TPM one after another | `user/src/volume_desk/anchor.rs::MOST_SAVED` | `user/src/volume_desk/tests/anchor.rs::a_disk_written_without_rest_wears_the_tpm_twelve_times_a_day` |
| Users unlocked at once | `libs/vault/src/keyring.rs::MAX_UNLOCKED` | Not tested yet |
| Bytes of a user name | `libs/vault/src/account.rs::MAX_NAME` | Not tested yet |
| Bytes of text one sealed item holds | `libs/vault/src/home.rs::MAX_ITEM` | `libs/vault/src/home/tests.rs::a_write_grows_the_item_up_to_the_limit_and_keeps_its_class` |

## Storage

| Limit | Constant | Tests |
| --- | --- | --- |
| Blocks of a volume | `libs/fs/src/v7/groups.rs::MAX_BLOCKS` | `libs/fs/src/v7/groups/tests.rs::extreme_a_volume_past_max_blocks_is_cut_to_it` |
| Levels of a volume's tag tree | `libs/fs/src/v7/groups.rs::MAX_LEVELS` | `libs/fs/src/v7/groups/tests.rs::extreme_a_tree_never_passes_max_levels` |
| Blocks of a volume's journal | `libs/fs/src/v7/groups.rs::MAX_JOURNAL` | `libs/fs/src/v7/groups/tests.rs::extreme_a_journal_past_its_limits_is_no_journal` |
| Slots of a volume's journal | `libs/fs/src/v7/groups.rs::MAX_SLOTS` | `libs/fs/src/v7/groups/tests.rs::extreme_a_journal_past_its_limits_is_no_journal` |
| Bytes of a file | `libs/fs/src/v7.rs::MAX_FILE` | `libs/fs/src/v7/inode/tests.rs::extreme_a_size_past_max_file_is_refused` |
| Inodes that the log of a volume names | `libs/fs/src/v7/log.rs::MAX_INODES` | `libs/fs/src/v7/log/tests.rs::extreme_a_number_from_max_inodes_on_is_refused` |
| Blocks of a file | `libs/fs/src/v7/inode.rs::MAX_FILE_BLOCKS` | `libs/fs/src/v7/inode/tests.rs::extreme_an_extent_ends_at_max_file_blocks` |
| Blocks of an encrypted file written at once | `libs/fs/src/v7/files/encrypted.rs::MAX_WRITTEN` | `libs/fs/src/v7/files/encrypted_props.rs::extreme_encrypted_content_past_its_limits_is_refused` |
| Blocks of an encrypted file read at once | `libs/fs/src/v7/files/encrypted.rs::MAX_READ` | `libs/fs/src/v7/files/encrypted_props.rs::extreme_encrypted_content_past_its_limits_is_refused` |
| Bytes of a file aside held in memory | `libs/fs/src/v7/files/drafts.rs::MAX_DRAFT` | `libs/fs/src/v7/files/draft_tests.rs::extreme_past_max_draft_or_max_drafts_a_file_aside_goes_to_the_disk` |
| Bytes of all the files aside held in memory | `libs/fs/src/v7/files/drafts.rs::MAX_DRAFTS` | `libs/fs/src/v7/files/draft_tests.rs::extreme_past_max_draft_or_max_drafts_a_file_aside_goes_to_the_disk` |
| Files of a volume aside at once | `libs/fs/src/v7/files/aside.rs::MAX_ASIDE` | `libs/fs/src/v7/files/aside_props.rs::extreme_no_more_than_max_aside_are_aside` |
| Bytes of the target of a guest link | `libs/fs/src/v7/inode.rs::MAX_GUEST_LINK` | `libs/fs/src/v7/inode/tests.rs::extreme_a_link_past_max_guest_link_is_refused` |
| Bytes of a file's guest attributes | `libs/fs/src/v7/inode.rs::MAX_GUEST_ATTRIBUTES` | `libs/fs/src/v7/inode/tests.rs::extreme_guest_attributes_past_their_limit_are_refused` |
| Levels of a file's extent tree | `libs/fs/src/v7/extents.rs::MAX_LEVEL` | `libs/fs/src/v7/extents/tests.rs::extreme_a_block_past_max_level_or_its_room_is_refused` |
| Bytes of a file name | `libs/fs/src/v7/directory.rs::MAX_NAME` | `libs/fs/src/v7/directory/tests.rs::extreme_a_name_past_max_name_is_refused` |
| Channels to directories and files that `files` lends at once | `libs/serve/src/channels.rs::MAX_CHANNELS` | `libs/serve/src/directory_tests.rs::at_most_max_channels_are_lent_and_each_that_closes_leaves_room`, `libs/serve/src/directory_tests.rs::channels_set_apart_come_back_once_the_last_of_them_closes` |
| Channels that come from one to a file, or to a directory that was entered without a number | `libs/serve/src/channels.rs::MAX_FROM_ONE` | `libs/serve/src/directory_tests.rs::one_that_was_entered_never_takes_every_channel`, `libs/serve/src/open_file_tests.rs::one_lent_file_never_takes_every_channel` |
| Channels to directories and files that are set apart for `users` | `libs/serve/src/channels.rs::MAX_OF_USERS` | `libs/serve/src/directory_tests.rs::programs_that_take_every_channel_leave_max_of_users_for_the_users_service` |
| Channels to an item that a program lent it holds | `user/src/lent_item.rs::MAX_ENDS` | `user/src/lent_item/tests.rs::a_program_holds_max_ends_channels_to_an_item` |
| Pages of a file that one call of a program copies | `libs/adkos/src/files/steps.rs::MAX_COPIED` | `libs/adkos/src/tests.rs::a_copy_holds_at_most_max_copied_pages` |
| Regions of memory lent at once on a channel to a file | `libs/serve/src/channels.rs::MAX_REGIONS` | `libs/serve/src/open_file_tests.rs::a_channel_lends_max_regions_and_each_taken_back_leaves_room` |
| Bytes that one call moves between a file and memory that was lent | `libs/serve/src/open_file.rs::MAX_MOVED` | `libs/serve/src/open_file_tests.rs::a_call_moves_max_moved_bytes_at_most` |
| Changed names kept for one that watches a directory | `libs/serve/src/channels.rs::MAX_CHANGED` | `libs/serve/src/directory_tests.rs::a_watch_keeps_max_changed_names_and_then_says_that_it_lost_them` |
| Bytes one block call moves | `libs/serve/src/block.rs::MAX_BYTES` | `libs/serve/tests/limits.rs::a_block_call_moves_up_to_max_bytes_and_refuses_more` |
| Disks the files service opens | `user/src/bin/files.rs::MAX_DISKS` | Not tested yet |
| Disks the installer lists | `user/src/bin/install.rs::MAX_DISKS` | Not tested yet |

## Drivers

| Limit | Constant | Tests |
| --- | --- | --- |
| Milliseconds a block transfer may take | `user/src/bin/block.rs::LIMIT` | Not tested yet |
| Milliseconds a block cache flush may take | `user/src/bin/block.rs::FLUSH_LIMIT` | Not tested yet |
| Milliseconds a virtio device may take to reset | `user/src/virtio.rs::RESET_LIMIT` | `user/src/virtio/tests.rs::a_reset_wait_ends_at_its_limit_and_counts_a_clock_jump_as_one_step` |
| Capabilities a virtio driver walks in its device's configuration | `user/src/virtio.rs::MAX_CAPABILITIES` | `user/src/virtio/tests.rs::a_list_that_loops_is_walked_at_most_its_limit`, `user/src/virtio/tests.rs::every_list_without_a_loop_fits_in_the_walk`, `user/src/virtio/tests.rs::a_list_that_loops_or_points_past_the_end_finds_nothing` |
| Milliseconds an NVMe command may take | `user/src/bin/nvme.rs::LIMIT` | Not tested yet |
| Milliseconds an NVMe cache flush may take | `user/src/bin/nvme.rs::FLUSH_LIMIT` | Not tested yet |
| Milliseconds an AHCI command may take | `user/src/bin/ahci.rs::LIMIT` | Not tested yet |
| Milliseconds an AHCI cache flush may take | `user/src/bin/ahci.rs::FLUSH_LIMIT` | Not tested yet |
| Milliseconds an xHCI command may take | `user/src/bin/xhci.rs::LIMIT` | Not tested yet |
| Scratchpad pages given to an xHCI controller | `user/src/bin/xhci.rs::MAX_SCRATCH` | Not tested yet |
| USB devices the xHCI driver attaches | `user/src/bin/xhci.rs::MAX_DEVICES` | Not tested yet |
| Hub tiers the xHCI driver follows | `libs/hid/src/xhci.rs::MAX_DEPTH` | Not tested yet |
| Extended capabilities of an xHCI controller read | `libs/hid/src/xhci.rs::MAX_CAPABILITIES` | Not tested yet |
| Transfer events kept while waiting for a command | `user/src/bin/xhci.rs::MAX_STASHED` | Not tested yet |
| Ports of a USB hub | `libs/hid/src/lib.rs::MAX_HUB_PORTS` | Not tested yet |
| LBA formats an NVMe namespace lists | `libs/disk/src/nvme.rs::MAX_FORMATS` | Not tested yet |
| Sectors an ATA disk may report | `libs/disk/src/ahci.rs::MAX_SECTORS` | Not tested yet |
| Bytes of a USB port's key in a report | `libs/report/src/usb.rs::MAX_PORT` | Not tested yet |
| Bytes a report field keeps | `libs/report/src/lib.rs::MAX_VALUE` | Not tested yet |

## Services, shell and reports

| Limit | Constant | Tests |
| --- | --- | --- |
| Least memory, in MiB, on which each build (debug, release, KASAN) opens the disk and the shell answers, on one CPU in QEMU with OVMF, 4 MiB above what was measured; `opens_the_disk_with_the_least_memory` boots at it in the merge queue and 2 MiB below it anywhere else, so that programs that grow fail there first, and `lacks_memory_cleanly_below_the_least` boots below what was measured, where a boot fails cleanly | `xtask/src/little_memory.rs::LEAST_MEMORY_MIB` | `xtask/src/little_memory.rs::each_build_falls_short_only_below_its_least_memory` |
| Records the shell lists | `libs/shell/src/lib.rs::MAX_RECORDS` | `libs/shell/tests/limits.rs::the_shell_lists_max_records_and_refuses_more` |
| Pending keys dropped in one call before a question | `libs/adkos/src/input.rs::MAX_DROPPED` | Not tested yet |
| Entries the shell reads for one line, of a directory or of all below it | `libs/shell/src/steps.rs::MAX_LISTED` | `libs/shell/src/steps/tests.rs::a_directory_with_too_many_entries_is_refused_whole`, `libs/shell/src/steps/tests.rs::a_walk_ends_at_the_most_entries_whatever_their_depth` |
| Bytes of the files one `grep` reads | `libs/shell/src/steps.rs::MAX_SEARCHED` | `libs/shell/src/steps/tests.rs::grep_reads_at_most_max_searched_bytes` |
| Lines `grep` finds | `libs/shell/src/steps.rs::MAX_FOUND` | `libs/shell/src/steps/tests.rs::grep_finds_at_most_max_found_lines` |
| Bytes of a shell path from the root | `libs/shell/src/files.rs::MAX_PATH` | Not tested yet |
| Words of a system object, a program's arguments or a filter | `libs/shell/src/grammar.rs::MAX_WORDS` | Not tested yet |
| `field=value` arguments of a shell line | `libs/shell/src/grammar.rs::MAX_FIELDS` | Not tested yet |
| Objects lent with `with` | `libs/shell/src/grammar.rs::MAX_LENT` | Not tested yet |
| Filters of a pipeline | `libs/shell/src/grammar.rs::MAX_FILTERS` | Not tested yet |
| Accounts `users` lists | `user/src/storage.rs::MAX_HOMES` | `user/src/storage/tests.rs::more_accounts_than_are_listed_list_none` |
| Pages of files `users` removes with an account | `user/src/account.rs::MAX_PAGES` | `user/src/tests.rs::a_service_that_always_lists_more_is_not_asked_for_ever` |
| Bytes of memory a line lends a program | `libs/shell/src/run.rs::MAX_MEMORY` | `libs/shell/src/run/tests.rs::a_program_is_lent_at_most_max_memory` |
| Bytes of an account name the shell sends to `users` | `libs/shell/src/users.rs::MAX_NAME` | Not tested yet |
| Columns a shell table shows | `libs/shell/src/records/table.rs::MAX_COLUMNS` | Not tested yet |
| Characters of the last column of a shell table | `libs/shell/src/records/table.rs::MAX_LAST` | `libs/shell/src/records/tests.rs::the_last_column_grows_to_max_last` |
| Characters of a shell table column | `libs/shell/src/records/table.rs::MAX_WIDTH` | Not tested yet |
| Bytes of one report record | `user/src/report.rs::MAX_TEXT` | Not tested yet |
| Records read of a reports zone | `user/src/report.rs::MAX_RECORDS` | `user/src/report/tests.rs::a_zone_that_always_promises_one_more_record_is_not_read_for_ever` |
| Bytes of an edited line | `libs/console/src/editor.rs::MAX_LINE` | `libs/console/src/limits.rs::an_edited_line_stops_at_max_line` |
| Bytes of a line the shell prints | `user/src/prompt.rs::MAX_PRINTED` | `user/src/prompt/tests.rs::a_printed_line_stops_at_max_printed` |
| Keys typed while a program holds the console | `libs/console/src/ahead.rs::MAX_AHEAD` | `libs/console/src/limits.rs::keys_typed_ahead_stop_at_max_ahead` |
| Columns of the console grid | `libs/console/src/lib.rs::MAX_COLUMNS` | `libs/console/src/limits.rs::the_grid_never_passes_max_columns_by_max_rows`, `libs/console/src/limits.rs::a_million_bytes_and_moves_stay_inside_the_grid` |
| Rows of the console grid | `libs/console/src/lib.rs::MAX_ROWS` | `libs/console/src/limits.rs::the_grid_never_passes_max_columns_by_max_rows`, `libs/console/src/limits.rs::a_million_bytes_and_moves_stay_inside_the_grid` |
| Numbers kept from one escape sequence | `libs/console/src/lib.rs::MAX_VALUES` | `libs/console/src/limits.rs::an_escape_sequence_keeps_only_max_values_numbers` |
| Bytes of messages that wait on one UDP port | `libs/net/src/ports.rs::MAX_WAITING` | `libs/net/src/ports.rs::a_port_keeps_so_much_and_counts_what_it_drops`, `libs/net/src/ports.rs::millions_of_messages_never_take_more_than_the_ports_may_keep` |
| Bytes that wait on all the UDP ports, past which each keeps only its least | `libs/net/src/ports.rs::MAX_WAITING_IN_ALL` | `libs/net/src/ports.rs::millions_of_messages_never_take_more_than_the_ports_may_keep` |
| Bytes that a UDP port may keep whatever waits on the others | `libs/net/src/ports.rs::MIN_WAITING` | `libs/net/src/ports.rs::full_ports_leave_each_of_the_others_its_least`, `libs/net/src/ports.rs::millions_of_messages_never_take_more_than_the_ports_may_keep` |
| Messages of one burst | `libs/serve/src/udp.rs::MAX_BURST` | `libs/serve/src/internet_tests.rs::a_burst_is_sent_in_messages_of_its_size` |
| Machines that a UDP socket remembers that it asked where they are | `libs/serve/src/udp.rs::MAX_ASKED` | `libs/serve/src/internet_tests.rs::a_socket_remembers_max_asked_machines`, `libs/serve/src/internet_tests.rs::a_socket_that_asks_for_every_machine_remembers_the_last_max_asked` |

## Protocols

| Limit | Constant | Tests |
| --- | --- | --- |
| Sectors in one block request | `libs/protocols/src/block.rs::MAX_SECTORS` | `libs/serve/tests/limits.rs::a_block_call_moves_up_to_max_bytes_and_refuses_more` |
| Bytes of block data in one message | `libs/protocols/src/block.rs::MAX_DATA` | `libs/protocols/src/tests/services.rs::the_data_of_a_block_is_bounded` |
| Bytes a disk driver moves at once | `libs/serve/src/block.rs::MAX_TRANSFER` | `libs/serve/src/block_queue_tests.rs::a_request_moves_up_to_what_the_disk_takes`, `user/src/block_queue.rs::a_disk_this_client_cannot_use_is_refused` |
| Bytes of one region lent to the queue of a disk or a network card | `libs/serve/src/regions.rs::MAX_REGION` | `libs/serve/src/block_queue_tests.rs::regions_are_few_and_a_number_serves_again_once_taken_back`, `libs/serve/src/network_queue_tests.rs::regions_are_few_and_short` |
| Packets in flight in one queue of a network card | `libs/serve/src/network_queue.rs::MAX_DEPTH` | `libs/serve/src/network_queue_tests.rs::a_queue_holds_the_largest_packet_and_no_more_than_the_most`, `libs/serve/src/network_tests.rs::a_queue_is_opened_only_as_the_card_can_serve_it` |
| Bytes of the model name of a disk | `libs/protocols/src/block_queue.rs::MAX_MODEL` | `libs/protocols/src/tests/classes.rs::the_model_of_a_disk_is_bounded` |
| Bytes of the serial number of a disk | `libs/protocols/src/block_queue.rs::MAX_SERIAL` | `libs/protocols/src/tests/classes.rs::the_serial_number_of_a_disk_is_bounded` |
| Outputs of a graphics card | `libs/protocols/src/display.rs::MAX_OUTPUTS` | `libs/protocols/src/tests/displays.rs::the_outputs_of_a_card_are_bounded` |
| Planes of a graphics card | `libs/protocols/src/display.rs::MAX_PLANES` | `libs/protocols/src/tests/displays.rs::the_planes_of_a_card_are_bounded` |
| Outputs one plane can be on | `libs/protocols/src/display_frames.rs::MAX_OUTPUTS` | `libs/protocols/src/tests/displays.rs::the_outputs_a_plane_can_be_on_are_bounded` |
| Timings of a screen in one answer | `libs/protocols/src/display_frames.rs::MAX_MODES` | `libs/protocols/src/tests/displays.rs::the_timings_told_at_once_are_bounded` |
| Picture formats of a plane in one answer | `libs/protocols/src/display_frames.rs::MAX_FORMATS` | `libs/protocols/src/tests/displays.rs::the_formats_told_at_once_are_bounded` |
| Steps of a pipeline for color | `libs/protocols/src/display_frames.rs::MAX_STEPS` | `libs/protocols/src/tests/displays.rs::the_steps_of_a_pipeline_are_bounded` |
| Memory areas of one picture | `libs/protocols/src/display_frames.rs::MAX_LAYERS` | `libs/protocols/src/tests/displays.rs::the_layers_of_a_picture_are_bounded` |
| Bytes on the light of a picture, for the screen | `libs/protocols/src/display_frames.rs::MAX_LIGHT` | `libs/protocols/src/tests/displays.rs::what_a_screen_is_told_of_the_light_is_bounded` |
| Changes of a commit in one message | `libs/protocols/src/display_frames.rs::MAX_CHANGES` | `libs/protocols/src/tests/displays.rs::the_changes_added_at_once_are_bounded` |
| Bytes of an input device's name | `libs/protocols/src/input_device.rs::MAX_NAME` | `libs/protocols/src/tests/classes.rs::the_name_of_an_input_device_is_bounded` |
| Axes of an input device | `libs/protocols/src/input_device.rs::MAX_AXES` | `libs/protocols/src/tests/classes.rs::the_axes_of_an_input_device_are_bounded` |
| Lights of an input device | `libs/protocols/src/input_device.rs::MAX_LIGHTS` | `libs/protocols/src/tests/classes.rs::the_lights_of_an_input_device_are_bounded` |
| Changes of an input device taken at once | `libs/protocols/src/input_device.rs::MAX_CHANGES` | `libs/protocols/src/tests/classes.rs::the_changes_taken_at_once_are_bounded` |
| Keys and buttons held down in one answer | `libs/protocols/src/input_device.rs::MAX_HELD` | `libs/protocols/src/tests/classes.rs::the_keys_held_down_are_bounded` |
| Outputs and inputs of a sound device | `libs/protocols/src/audio.rs::MAX_PORTS` | `libs/protocols/src/tests/classes.rs::the_ports_of_a_sound_device_are_bounded` |
| Bytes of the name of a sound output or input | `libs/protocols/src/audio.rs::MAX_NAME` | `libs/protocols/src/tests/classes.rs::the_name_of_a_sound_port_is_bounded` |
| Audio formats in one answer | `libs/protocols/src/audio.rs::MAX_FORMATS` | `libs/protocols/src/tests/classes.rs::the_formats_of_a_sound_port_are_bounded` |
| Channels of an audio stream | `libs/protocols/src/audio.rs::MAX_CHANNELS` | `libs/protocols/src/tests/classes.rs::the_channels_of_a_sound_format_are_bounded` |
| Bytes of an address in a rule of a network card | `libs/protocols/src/network.rs::MAX_IP` | `libs/protocols/src/tests/networks.rs::the_address_of_a_flow_is_bounded` |
| Bytes of the group addresses a network card receives | `libs/protocols/src/network.rs::MAX_GROUPS` | `libs/protocols/src/tests/networks.rs::the_groups_of_a_network_card_are_bounded` |
| Bytes of the key that spreads flows over queues | `libs/protocols/src/network.rs::MAX_KEY` | `libs/protocols/src/tests/networks.rs::the_key_that_spreads_flows_is_bounded` |
| Entries of the table that spreads flows over queues | `libs/protocols/src/network.rs::MAX_TABLE` | `libs/protocols/src/tests/networks.rs::the_table_that_spreads_flows_is_bounded` |
| Pieces of memory of one packet sent | `libs/protocols/src/network_queue.rs::MAX_PIECES` | `libs/protocols/src/tests/networks.rs::the_pieces_of_a_packet_are_bounded` |
| Packets received in one answer | `libs/protocols/src/network_queue.rs::MAX_PACKETS` | `libs/protocols/src/tests/networks.rs::the_packets_received_at_once_are_bounded` |
| Channels of a radio | `libs/protocols/src/wireless.rs::MAX_CHANNELS` | `libs/protocols/src/tests/networks.rs::the_channels_of_a_radio_are_bounded` |
| Ciphers of a radio | `libs/protocols/src/wireless.rs::MAX_CIPHERS` | `libs/protocols/src/tests/networks.rs::the_ciphers_of_a_radio_are_bounded` |
| Rules for the radios of a country | `libs/protocols/src/wireless.rs::MAX_RULES` | `libs/protocols/src/tests/networks.rs::the_rules_of_a_country_are_bounded` |
| Bytes that say what a radio can do | `libs/protocols/src/wireless.rs::MAX_ABILITIES` | `libs/protocols/src/tests/networks.rs::the_abilities_of_a_radio_are_bounded` |
| Channels one Wi-Fi scan names | `libs/protocols/src/wireless.rs::MAX_SCANNED` | `libs/protocols/src/tests/networks.rs::the_channels_of_a_scan_are_bounded` |
| Bytes of the name of a Wi-Fi network | `libs/protocols/src/wireless.rs::MAX_NAME` | `libs/protocols/src/tests/networks.rs::the_name_of_a_wireless_network_is_bounded` |
| Bytes of a Wi-Fi key | `libs/protocols/src/wireless.rs::MAX_KEY` | `libs/protocols/src/tests/networks.rs::the_key_of_a_radio_is_bounded` |
| Bytes of a Wi-Fi management frame | `libs/protocols/src/wireless.rs::MAX_FRAME` | `libs/protocols/src/tests/networks.rs::a_frame_of_a_radio_is_bounded` |
| Bytes of the name of an accelerator | `libs/protocols/src/compute.rs::MAX_NAME` | `libs/protocols/src/tests/accelerators.rs::the_name_of_an_accelerator_is_bounded` |
| Kinds of memory of an accelerator | `libs/protocols/src/compute.rs::MAX_HEAPS` | `libs/protocols/src/tests/accelerators.rs::the_heaps_of_an_accelerator_are_bounded` |
| Kinds of engine whose time is told | `libs/protocols/src/compute.rs::MAX_ENGINES` | `libs/protocols/src/tests/accelerators.rs::the_engines_whose_time_is_told_are_bounded` |
| Bytes of the name of a format of commands | `libs/protocols/src/compute_context.rs::MAX_NAME` | `libs/protocols/src/tests/accelerators.rs::the_name_of_a_command_format_is_bounded` |
| Kinds of memory a context sees | `libs/protocols/src/compute_context.rs::MAX_HEAPS` | `libs/protocols/src/tests/accelerators.rs::the_heaps_a_context_sees_are_bounded` |
| Kinds of engine a context sees | `libs/protocols/src/compute_context.rs::MAX_ENGINES` | `libs/protocols/src/tests/accelerators.rs::the_engines_a_context_sees_are_bounded` |
| Bytes on an accelerator in one answer | `libs/protocols/src/compute_context.rs::MAX_DETAILS` | `libs/protocols/src/tests/accelerators.rs::the_details_of_an_accelerator_are_bounded` |
| Bytes of the options of memory or a queue of an accelerator | `libs/protocols/src/compute_context.rs::MAX_OPTIONS` | `libs/protocols/src/tests/accelerators.rs::the_options_of_an_allocation_are_bounded` |
| Pieces of work asked at once | `libs/protocols/src/compute_context.rs::MAX_WORK` | `libs/protocols/src/tests/accelerators.rs::the_work_asked_at_once_is_bounded` |
| Points of timelines waited for, or signaled, at once | `libs/protocols/src/compute_context.rs::MAX_POINTS` | `libs/protocols/src/tests/accelerators.rs::the_points_waited_for_at_once_are_bounded` |
| Ranges of addresses changed at once | `libs/protocols/src/compute_context.rs::MAX_BINDINGS` | `libs/protocols/src/tests/accelerators.rs::the_bindings_changed_at_once_are_bounded` |
| Abilities of a video device in one answer | `libs/protocols/src/video.rs::MAX_ABILITIES` | `libs/protocols/src/tests/videos.rs::the_abilities_told_at_once_are_bounded` |
| Picture formats of a video device in one answer | `libs/protocols/src/video.rs::MAX_FORMATS` | `libs/protocols/src/tests/videos.rs::the_formats_told_at_once_are_bounded` |
| Memory areas of one picture of a video | `libs/protocols/src/video_session.rs::MAX_LAYERS` | `libs/protocols/src/tests/videos.rs::the_layers_of_a_picture_are_bounded` |
| Pieces of memory of one coded picture | `libs/protocols/src/video_session.rs::MAX_PIECES` | `libs/protocols/src/tests/videos.rs::the_pieces_of_a_coded_picture_are_bounded` |
| Pictures that one is made from | `libs/protocols/src/video_session.rs::MAX_REFERENCES` | `libs/protocols/src/tests/videos.rs::the_references_of_a_picture_are_bounded` |
| Points of timelines waited for, or signaled, by one picture | `libs/protocols/src/video_session.rs::MAX_POINTS` | `libs/protocols/src/tests/videos.rs::the_points_of_a_picture_are_bounded` |
| Memory areas of one picture of a video stream | `libs/protocols/src/video_stream.rs::MAX_LAYERS` | `libs/protocols/src/tests/videos.rs::the_layers_of_a_picture_of_a_stream_are_bounded` |
| Points of timelines waited for by what a video stream is given | `libs/protocols/src/video_stream.rs::MAX_POINTS` | `libs/protocols/src/tests/videos.rs::the_points_a_stream_waits_for_are_bounded` |
| Picture formats a video decoder gives | `libs/protocols/src/video_stream.rs::MAX_FORMATS` | `libs/protocols/src/tests/videos.rs::the_formats_a_decoder_gives_are_bounded` |
| Bytes on the light of a video | `libs/protocols/src/video_stream.rs::MAX_LIGHT` | `libs/protocols/src/tests/videos.rs::what_a_stream_says_of_the_light_is_bounded` |
| Settings of a video encoder changed at once | `libs/protocols/src/video_stream.rs::MAX_SETTINGS` | `libs/protocols/src/tests/videos.rs::the_settings_changed_at_once_are_bounded` |
| Modes a partner offers on a USB-C port | `libs/protocols/src/usb_c.rs::MAX_MODES` | `libs/protocols/src/tests/buses.rs::the_modes_of_a_usb_c_partner_are_bounded` |
| Bytes of serial data in one message | `libs/protocols/src/serial.rs::MAX_DATA` | `libs/protocols/src/tests/classes.rs::the_data_of_a_serial_message_is_bounded` |
| Bytes of a sensor's name | `libs/protocols/src/sensor.rs::MAX_NAME` | `libs/protocols/src/tests/classes.rs::the_name_of_a_sensor_is_bounded` |
| Sensors in one answer | `libs/protocols/src/sensor.rs::MAX_SENSORS` | `libs/protocols/src/tests/classes.rs::the_sensors_of_a_device_are_bounded` |
| Values of one sensor sample | `libs/protocols/src/sensor.rs::MAX_VALUES` | `libs/protocols/src/tests/classes.rs::the_values_of_a_sample_are_bounded` |
| Sensor samples taken at once | `libs/protocols/src/sensor.rs::MAX_SAMPLES` | `libs/protocols/src/tests/classes.rs::the_samples_taken_at_once_are_bounded` |
| Bytes of the path of a directory with a key | `libs/protocols/src/sealed.rs::MAX_PATH` | `libs/protocols/src/tests/sealed.rs::the_path_of_a_sealed_directory_is_bounded` |
| Bytes of an encrypted name in a message | `libs/protocols/src/sealed.rs::MAX_NAME` | `libs/protocols/src/tests/sealed.rs::a_sealed_name_is_bounded` |
| Encrypted entries in one answer | `libs/protocols/src/sealed.rs::MAX_ENTRIES` | `libs/protocols/src/tests/sealed.rs::the_entries_of_a_sealed_page_are_bounded`, `libs/serve/src/sealed_tests.rs::a_page_lists_max_entries_and_says_whether_more_follow` |
| Encrypted blocks moved in one call | `libs/protocols/src/sealed.rs::MAX_BLOCKS` | `libs/serve/src/sealed_tests.rs::a_call_moves_at_most_max_blocks_and_only_what_the_memory_holds` |
| Bytes of screen text in one message | `libs/protocols/src/screen.rs::MAX_TEXT` | `libs/protocols/src/tests/services.rs::the_text_sent_to_the_screen_is_bounded` |
| Bytes of an echo label | `libs/protocols/src/echo.rs::MAX_LABEL` | `libs/protocols/src/tests/services.rs::the_label_of_an_echo_is_bounded` |
| Bytes of a program's arguments | `libs/protocols/src/process.rs::MAX_ARGUMENTS` | `libs/protocols/src/tests/services.rs::the_arguments_of_a_program_are_bounded` |
| Bytes of the name of a fault | `libs/protocols/src/process.rs::MAX_FAULT` | `libs/protocols/src/tests/devices.rs::the_name_of_a_fault_is_bounded` |
| Bytes of an account name | `libs/protocols/src/account.rs::MAX_NAME` | `libs/protocols/src/tests/services.rs::the_name_of_an_account_is_bounded` |
| Bytes of a secret | `libs/protocols/src/account.rs::MAX_SECRET` | `libs/protocols/src/tests/services.rs::a_secret_is_bounded` |
| Bytes of a recovery code | `libs/protocols/src/account.rs::MAX_CODE` | `libs/protocols/src/tests/services.rs::a_recovery_code_is_bounded` |
| Accounts in one answer to `ls user` | `libs/protocols/src/account.rs::MAX_LISTED` | `user/src/account_desk/tests.rs::a_list_longer_than_an_answer_goes_on_after_the_last_name`, `user/src/account_answers/tests.rs::the_longest_list_of_accounts_fits_one_message`, `user/src/account_steps/tests.rs::a_service_that_always_lists_more_accounts_is_not_asked_for_ever` |
| Bytes of a stored item | `libs/protocols/src/account.rs::MAX_ITEM` | `libs/protocols/src/tests/services.rs::a_stored_item_is_bounded` |
| Bytes of stream data in one message | `libs/protocols/src/socket.rs::MAX_DATA` | `libs/protocols/src/tests/services.rs::the_data_of_a_stream_is_bounded` |
| Bytes of one datagram | `libs/protocols/src/socket.rs::MAX_DATAGRAM` | `libs/protocols/src/tests/services.rs::a_datagram_is_bounded` |
| Bytes of a host name | `libs/protocols/src/socket.rs::MAX_NAME` | `libs/protocols/src/tests/services.rs::the_name_of_a_host_is_bounded` |
| Bytes of a sample name | `libs/protocols/src/sample.rs::MAX_NAME` | `libs/protocols/src/tests/services.rs::the_path_of_a_sample_is_bounded` |
| Disks the installer offers | `libs/protocols/src/install.rs::MAX_DISKS` | `libs/protocols/src/tests/services.rs::the_disks_an_installer_offers_are_bounded` |
| Bytes of a disk's name for the installer | `libs/protocols/src/install.rs::MAX_NAME` | `libs/protocols/src/tests/services.rs::the_name_of_a_disk_to_install_on_is_bounded` |
| Bytes of a partition's kind for the installer | `libs/protocols/src/install.rs::MAX_KIND` | `libs/protocols/src/tests/services.rs::the_kind_of_a_partition_is_bounded` |
| Bytes of a device's text | `libs/protocols/src/device.rs::MAX_TEXT` | `libs/protocols/src/tests/services.rs::the_text_of_a_device_is_bounded` |
| Protocols one device offers | `libs/protocols/src/device.rs::MAX_PROTOCOLS` | `libs/protocols/src/tests/services.rs::the_protocols_of_a_device_are_bounded` |
| Power states of a device | `libs/protocols/src/device_power.rs::MAX_STATES` | `libs/protocols/src/tests/devices.rs::the_states_of_a_device_are_bounded` |
| Bytes of the model or serial number in a device's health | `libs/protocols/src/device_health.rs::MAX_TEXT` | `libs/protocols/src/tests/devices.rs::the_names_a_device_gives_of_itself_are_bounded` |
| Bytes of the name or version of a device's firmware | `libs/protocols/src/device_firmware.rs::MAX_TEXT` | `libs/protocols/src/tests/devices.rs::the_names_and_versions_of_firmware_are_bounded` |
| Parts of a device's firmware | `libs/protocols/src/device_firmware.rs::MAX_PARTS` | `libs/protocols/src/tests/devices.rs::the_parts_of_a_devices_firmware_are_bounded` |
| Bytes of the name of firmware a driver loads | `libs/protocols/src/firmware.rs::MAX_NAME` | `libs/protocols/src/tests/devices.rs::the_name_of_an_image_to_load_is_bounded` |
| Bytes a program says of its health | `libs/protocols/src/health.rs::MAX_DETAIL` | `libs/protocols/src/tests/devices.rs::what_a_program_says_of_its_health_is_bounded` |
| Parts of one I2C transfer | `libs/protocols/src/i2c.rs::MAX_OPERATIONS` | `libs/protocols/src/tests/buses.rs::the_operations_of_an_i2c_transfer_are_bounded` |
| Bytes an I2C transfer writes, or reads | `libs/protocols/src/i2c.rs::MAX_DATA` | `libs/protocols/src/tests/buses.rs::the_data_of_an_i2c_transfer_is_bounded` |
| Parts of one SPI transfer | `libs/protocols/src/spi.rs::MAX_OPERATIONS` | `libs/protocols/src/tests/buses.rs::the_operations_of_an_spi_transfer_are_bounded` |
| Bytes an SPI transfer sends, or receives | `libs/protocols/src/spi.rs::MAX_DATA` | `libs/protocols/src/tests/buses.rs::the_data_of_an_spi_transfer_is_bounded` |
| GPIO pins granted to one client | `libs/protocols/src/gpio.rs::MAX_PINS` | `libs/protocols/src/tests/buses.rs::the_pins_of_a_grant_are_bounded` |
| Bytes of a GPIO pin's name | `libs/protocols/src/gpio.rs::MAX_NAME` | `libs/protocols/src/tests/buses.rs::the_name_of_a_pin_is_bounded` |
| Bytes of USB control data or of a descriptor in one message | `libs/protocols/src/usb_device.rs::MAX_DATA` | `libs/protocols/src/tests/buses.rs::the_data_of_a_usb_control_request_is_bounded` |
| Interfaces of a USB device granted to one client | `libs/protocols/src/usb_device.rs::MAX_INTERFACES` | `libs/protocols/src/tests/buses.rs::the_interfaces_granted_of_a_usb_device_are_bounded` |
| Bytes of a USB transfer in a message | `libs/protocols/src/usb_endpoint.rs::MAX_DATA` | `libs/protocols/src/tests/buses.rs::the_data_of_a_usb_transfer_in_a_message_is_bounded` |
| Service intervals in one isochronous USB transfer | `libs/protocols/src/usb_endpoint.rs::MAX_INTERVALS` | `libs/protocols/src/tests/buses.rs::the_intervals_of_an_isochronous_transfer_are_bounded` |
| Bytes written to a terminal in one message | `libs/protocols/src/terminal.rs::MAX_WRITE` | `libs/protocols/src/tests/terminals.rs::the_bytes_written_at_once_are_bounded` |
| Bytes of typed or pasted text in one input of a terminal; a longer text comes in several | `libs/protocols/src/terminal.rs::MAX_TEXT` | `libs/protocols/src/tests/terminals.rs::the_text_of_an_input_is_bounded` |
| Inputs of a terminal taken at once | `libs/protocols/src/terminal.rs::MAX_INPUTS` | `libs/protocols/src/tests/terminals.rs::the_inputs_taken_at_once_are_bounded` |
| Bytes of an argument in one piece; a longer one takes several, as a program is told it | `libs/protocols/src/program.rs::MAX_ARGUMENT` | `libs/protocols/src/tests/launches.rs::the_text_of_an_argument_is_bounded` |
| Arguments, or pieces of them, in one message, as a program is told them | `libs/protocols/src/program.rs::MAX_ARGUMENTS` | `libs/protocols/src/tests/launches.rs::the_arguments_in_a_message_are_bounded` |
| Bytes of the value of a variable in one piece; a longer one takes several, as a program is told it | `libs/protocols/src/program.rs::MAX_VALUE` | `libs/protocols/src/tests/launches.rs::the_value_of_a_variable_is_bounded` |
| Variables, or pieces of them, in one message, as a program is told them | `libs/protocols/src/program.rs::MAX_VARIABLES` | `libs/protocols/src/tests/launches.rs::the_variables_in_a_message_are_bounded` |
| Bytes of the name of a variable or an object, as a program is told it | `libs/protocols/src/program.rs::MAX_NAME` | `libs/protocols/src/tests/launches.rs::the_names_are_bounded` |
| Bytes of an argument in one piece; a longer one takes several, as a program to start is given it | `libs/protocols/src/launch_program.rs::MAX_ARGUMENT` | `libs/protocols/src/tests/launches.rs::the_text_of_an_argument_is_bounded` |
| Arguments, or pieces of them, in one message, as a program to start is given them | `libs/protocols/src/launch_program.rs::MAX_ARGUMENTS` | `libs/protocols/src/tests/launches.rs::the_arguments_in_a_message_are_bounded` |
| Bytes of the value of a variable in one piece; a longer one takes several, as a program to start is given it | `libs/protocols/src/launch_program.rs::MAX_VALUE` | `libs/protocols/src/tests/launches.rs::the_value_of_a_variable_is_bounded` |
| Variables, or pieces of them, in one message, as a program to start is given them | `libs/protocols/src/launch_program.rs::MAX_VARIABLES` | `libs/protocols/src/tests/launches.rs::the_variables_in_a_message_are_bounded` |
| Bytes of the name of a variable or an object, as a program to start is given it | `libs/protocols/src/launch_program.rs::MAX_NAME` | `libs/protocols/src/tests/launches.rs::the_names_are_bounded` |
| Bytes read or written in one message of a byte stream | `libs/protocols/src/byte_stream.rs::MAX_DATA` | `libs/protocols/src/tests/launches.rs::the_bytes_of_a_stream_in_a_message_are_bounded` |
| Bytes of the name of a program to start | `libs/protocols/src/launch.rs::MAX_NAME` | `libs/protocols/src/tests/launches.rs::the_names_are_bounded` |
| Bytes of a language tag in the settings of a program | `libs/protocols/src/program.rs::MAX_TAG` | `libs/protocols/src/tests/launches.rs::the_tags_of_the_settings_are_bounded` |
| Languages in the settings of a program | `libs/protocols/src/program.rs::MAX_LANGUAGES` | `libs/protocols/src/tests/launches.rs::the_languages_are_bounded` |
| Bytes of the time zone in the settings of a program | `libs/protocols/src/program.rs::MAX_ZONE` | `libs/protocols/src/tests/launches.rs::the_time_zone_is_bounded` |
| Bytes of the name of a machine asked for | `libs/protocols/src/internet.rs::MAX_NAME` | `libs/protocols/src/tests/internet.rs::the_name_of_a_machine_is_bounded` |
| Addresses of a name told at once | `libs/protocols/src/internet.rs::MAX_ADDRESSES` | `libs/protocols/src/tests/internet.rs::the_addresses_of_a_name_are_bounded` |
| Bytes of an address in `internet` | `libs/protocols/src/internet.rs::MAX_IP` | `libs/protocols/src/tests/internet.rs::the_bytes_of_an_address_are_bounded` |
| Bytes of an address in `tcp` | `libs/protocols/src/tcp.rs::MAX_IP` | `libs/protocols/src/tests/internet.rs::the_bytes_of_an_address_are_bounded` |
| Bytes of an address in `tcp_listener` | `libs/protocols/src/tcp_listener.rs::MAX_IP` | `libs/protocols/src/tests/internet.rs::the_bytes_of_an_address_are_bounded` |
| Bytes of an address in `udp` | `libs/protocols/src/udp.rs::MAX_IP` | `libs/protocols/src/tests/internet.rs::the_bytes_of_an_address_are_bounded` |
| Bytes of a connection in one message | `libs/protocols/src/tcp.rs::MAX_DATA` | `libs/protocols/src/tests/internet.rs::the_bytes_of_a_connection_in_a_message_are_bounded` |
| Bytes of a datagram in one message | `libs/protocols/src/udp.rs::MAX_DATA` | `libs/protocols/src/tests/internet.rs::the_bytes_of_a_datagram_in_a_message_are_bounded` |
| Bytes of a path below a directory that was lent | `libs/protocols/src/directory.rs::MAX_PATH` | `libs/protocols/src/tests/files.rs::the_path_below_a_directory_is_bounded` |
| Bytes of the name of an entry of a directory | `libs/protocols/src/directory.rs::MAX_NAME` | `libs/protocols/src/tests/files.rs::the_name_of_an_entry_is_bounded` |
| Entries of a directory listed at once | `libs/protocols/src/directory.rs::MAX_ENTRIES` | `libs/protocols/src/tests/files.rs::the_entries_listed_at_once_are_bounded` |
| Bytes of an open file in one message | `libs/protocols/src/open_file.rs::MAX_DATA` | `libs/protocols/src/tests/files.rs::the_bytes_of_a_file_in_a_message_are_bounded` |
| Bytes of the version of the time zones | `libs/protocols/src/time.rs::MAX_VERSION` | `libs/protocols/src/tests/time.rs::the_version_of_the_zones_is_bounded` |
| Bytes of the title of a new window | `libs/protocols/src/surfaces.rs::MAX_TITLE` | `libs/protocols/src/tests/surfaces.rs::the_title_of_a_window_is_bounded` |
| Formats for pictures told at once | `libs/protocols/src/surfaces.rs::MAX_FORMATS` | `libs/protocols/src/tests/surfaces.rs::the_formats_told_at_once_are_bounded` |
| Bytes of the title of a window | `libs/protocols/src/surface.rs::MAX_TITLE` | `libs/protocols/src/tests/surfaces.rs::the_title_of_a_window_is_bounded` |
| Memory areas of a picture of a window | `libs/protocols/src/surface.rs::MAX_LAYERS` | `libs/protocols/src/tests/surfaces.rs::the_layers_of_a_picture_are_bounded` |
| Rectangles that changed in a frame | `libs/protocols/src/surface.rs::MAX_DAMAGE` | `libs/protocols/src/tests/surfaces.rs::the_damage_of_a_frame_is_bounded` |
| Bytes of typed text in one part | `libs/protocols/src/window_input.rs::MAX_TEXT` | `libs/protocols/src/tests/surfaces.rs::the_text_of_an_edit_is_bounded` |
| Bytes of the text around the cursor | `libs/protocols/src/window_input.rs::MAX_AROUND` | `libs/protocols/src/tests/surfaces.rs::the_text_around_the_cursor_is_bounded` |
| Acts of the person told at once | `libs/protocols/src/window_input.rs::MAX_ACTS` | `libs/protocols/src/tests/surfaces.rs::the_acts_told_at_once_are_bounded` |
| Bytes of a text of the tree of a window in one part | `libs/protocols/src/accessibility.rs::MAX_TEXT` | `libs/protocols/src/tests/accessibility.rs::the_text_of_a_node_is_bounded` |
| Changes to the tree of a window in one call | `libs/protocols/src/accessibility.rs::MAX_CHANGES` | `libs/protocols/src/tests/accessibility.rs::the_changes_told_at_once_are_bounded` |
| Nodes inside another in one change | `libs/protocols/src/accessibility.rs::MAX_CHILDREN` | `libs/protocols/src/tests/accessibility.rs::the_children_in_a_change_are_bounded` |
| Characters of a run in one change | `libs/protocols/src/accessibility.rs::MAX_CHARACTERS` | `libs/protocols/src/tests/accessibility.rs::the_characters_in_a_change_are_bounded` |
| Acts asked of a program for the person at once | `libs/protocols/src/accessibility.rs::MAX_ASKS` | `libs/protocols/src/tests/accessibility.rs::the_acts_asked_at_once_are_bounded` |
| Bytes of the kind of what is copied or dragged | `libs/protocols/src/transfer.rs::MAX_KIND` | `libs/protocols/src/tests/transfer.rs::the_kinds_of_what_is_copied_are_bounded` |
| Kinds that a window takes, told at once | `libs/protocols/src/transfer.rs::MAX_KINDS` | `libs/protocols/src/tests/transfer.rs::the_kinds_of_what_is_copied_are_bounded` |
| Bytes of the name of a file that is copied or dragged | `libs/protocols/src/transfer.rs::MAX_NAME` | `libs/protocols/src/tests/transfer.rs::the_name_of_a_file_that_is_copied_is_bounded` |
| Bytes of a kind of what was pasted or dropped | `libs/protocols/src/offer.rs::MAX_KIND` | `libs/protocols/src/tests/transfer.rs::the_kinds_of_an_offer_are_bounded` |
| Kinds of what was pasted or dropped, told at once | `libs/protocols/src/offer.rs::MAX_KINDS` | `libs/protocols/src/tests/transfer.rs::the_kinds_of_an_offer_are_bounded` |
| Bytes of the name of a file that was pasted or dropped | `libs/protocols/src/offer.rs::MAX_NAME` | `libs/protocols/src/tests/transfer.rs::the_files_of_an_offer_are_bounded` |
| Files that were pasted or dropped, told at once | `libs/protocols/src/offer.rs::MAX_FILES` | `libs/protocols/src/tests/transfer.rs::the_files_of_an_offer_are_bounded` |
| Bytes of the topic of what a program logs | `libs/protocols/src/log.rs::MAX_TOPIC` | `libs/protocols/src/tests/logs.rs::what_a_program_writes_is_bounded` |
| Bytes of the text of what a program logs | `libs/protocols/src/log.rs::MAX_TEXT` | `libs/protocols/src/tests/logs.rs::what_a_program_writes_is_bounded` |
| Bytes of the name of a field that a program logs | `libs/protocols/src/log.rs::MAX_NAME` | `libs/protocols/src/tests/logs.rs::what_a_program_writes_is_bounded` |
| Bytes of a text in a field that a program logs | `libs/protocols/src/log.rs::MAX_VALUE` | `libs/protocols/src/tests/logs.rs::what_a_program_writes_is_bounded` |
| Fields of one record that a program logs | `libs/protocols/src/log.rs::MAX_FIELDS` | `libs/protocols/src/tests/logs.rs::what_a_program_writes_is_bounded` |
| Bytes of the id of the work that a record is of | `libs/protocols/src/log.rs::MAX_TRACE` | `libs/protocols/src/tests/logs.rs::what_a_program_writes_is_bounded` |
| Bytes of the source file where a program gave up | `libs/protocols/src/log.rs::MAX_FILE` | `libs/protocols/src/tests/logs.rs::what_a_program_writes_is_bounded` |
| Bytes of the topic of a record of a log | `libs/protocols/src/log_reader.rs::MAX_TOPIC` | `libs/protocols/src/tests/logs.rs::what_is_read_of_a_program_is_bounded` |
| Bytes of the text of a record of a log | `libs/protocols/src/log_reader.rs::MAX_TEXT` | `libs/protocols/src/tests/logs.rs::what_is_read_of_a_program_is_bounded` |
| Bytes of the name of a field of a log | `libs/protocols/src/log_reader.rs::MAX_NAME` | `libs/protocols/src/tests/logs.rs::what_is_read_of_a_program_is_bounded` |
| Bytes of a text in a field of a log | `libs/protocols/src/log_reader.rs::MAX_VALUE` | `libs/protocols/src/tests/logs.rs::what_is_read_of_a_program_is_bounded` |
| Fields of one record of a log | `libs/protocols/src/log_reader.rs::MAX_FIELDS` | `libs/protocols/src/tests/logs.rs::what_is_read_of_a_program_is_bounded` |
| Bytes of the id of the work in a record of a log | `libs/protocols/src/log_reader.rs::MAX_TRACE` | `libs/protocols/src/tests/logs.rs::what_is_read_of_a_program_is_bounded` |
| Bytes of the name of a fault in a log | `libs/protocols/src/log_reader.rs::MAX_FAULT` | `libs/protocols/src/tests/logs.rs::what_is_read_of_a_failure_is_bounded` |
| Bytes of the digest of a program that failed | `libs/protocols/src/log_reader.rs::MAX_IMAGE` | `libs/protocols/src/tests/logs.rs::what_is_read_of_a_failure_is_bounded` |
| Calls that a log tells of a failure | `libs/protocols/src/log_reader.rs::MAX_FRAMES` | `libs/protocols/src/tests/logs.rs::what_is_read_of_a_failure_is_bounded` |
| Bytes of the source file where the kernel or a program gave up, in a log | `libs/protocols/src/log_reader.rs::MAX_FILE` | `libs/protocols/src/tests/logs.rs::what_is_read_of_a_failure_is_bounded` |
| Bytes of the `id` of who wrote an entry of a log | `libs/protocols/src/log_reader.rs::MAX_ID` | `libs/protocols/src/tests/logs.rs::who_wrote_an_entry_and_when_is_bounded` |
| Bytes of what a program tells of its health, in a log | `libs/protocols/src/log_reader.rs::MAX_DETAIL` | `libs/protocols/src/tests/logs.rs::what_is_read_of_a_failure_is_bounded` |
| Bytes of the identifier of a publisher in a log | `libs/protocols/src/log_reader.rs::MAX_KEY` | `libs/protocols/src/tests/logs.rs::who_wrote_an_entry_and_when_is_bounded` |
| Bytes of the name of a program from a file in a log | `libs/protocols/src/log_reader.rs::MAX_LABEL` | `libs/protocols/src/tests/logs.rs::who_wrote_an_entry_and_when_is_bounded` |
| Bytes that name a start of the machine in a log | `libs/protocols/src/log_reader.rs::MAX_BOOT` | `libs/protocols/src/tests/logs.rs::who_wrote_an_entry_and_when_is_bounded` |
| Bytes of the name of a number that a program tells | `libs/protocols/src/metrics.rs::MAX_METRIC` | `libs/protocols/src/tests/metrics.rs::what_a_program_declares_is_bounded` |
| Bytes that say what a number counts | `libs/protocols/src/metrics.rs::MAX_ABOUT` | `libs/protocols/src/tests/metrics.rs::what_a_program_declares_is_bounded` |
| Labels of a number that a program tells | `libs/protocols/src/metrics.rs::MAX_LABELS` | `libs/protocols/src/tests/metrics.rs::what_a_program_declares_is_bounded` |
| Bytes of the name of a label | `libs/protocols/src/metrics.rs::MAX_NAME` | `libs/protocols/src/tests/metrics.rs::what_a_program_declares_is_bounded` |
| Bytes of the value of a label | `libs/protocols/src/metrics.rs::MAX_LABEL` | `libs/protocols/src/tests/metrics.rs::what_a_program_declares_is_bounded` |
| Numbers that a program tells in one message | `libs/protocols/src/metrics.rs::MAX_READINGS` | `libs/protocols/src/tests/metrics.rs::what_a_program_tells_at_once_is_bounded` |
| Steps of a spread that a program tells | `libs/protocols/src/metrics.rs::MAX_BUCKETS` | `libs/protocols/src/tests/metrics.rs::what_a_program_tells_at_once_is_bounded` |
| Bytes of the name of a number that is read | `libs/protocols/src/metrics_reader.rs::MAX_METRIC` | `libs/protocols/src/tests/metrics.rs::what_is_read_of_a_number_is_bounded` |
| Bytes that say what a number that is read counts | `libs/protocols/src/metrics_reader.rs::MAX_ABOUT` | `libs/protocols/src/tests/metrics.rs::what_is_read_of_a_number_is_bounded` |
| Labels of a number that is read | `libs/protocols/src/metrics_reader.rs::MAX_LABELS` | `libs/protocols/src/tests/metrics.rs::what_is_read_of_a_number_is_bounded` |
| Bytes of the name of a label that is read | `libs/protocols/src/metrics_reader.rs::MAX_NAME` | `libs/protocols/src/tests/metrics.rs::what_is_read_of_a_number_is_bounded` |
| Bytes of the value of a label that is read | `libs/protocols/src/metrics_reader.rs::MAX_LABEL` | `libs/protocols/src/tests/metrics.rs::what_is_read_of_a_number_is_bounded` |
| Steps of a spread that is read | `libs/protocols/src/metrics_reader.rs::MAX_BUCKETS` | `libs/protocols/src/tests/metrics.rs::what_is_read_of_a_number_is_bounded` |
| Bytes of the `id` of whom a number is about | `libs/protocols/src/metrics_reader.rs::MAX_ID` | `libs/protocols/src/tests/metrics.rs::what_is_read_of_a_number_is_bounded` |
| Bytes of the identifier of a publisher beside a number | `libs/protocols/src/metrics_reader.rs::MAX_KEY` | `libs/protocols/src/tests/metrics.rs::what_is_read_of_a_number_is_bounded` |
| Bytes of the digest of a program from a file beside a number | `libs/protocols/src/metrics_reader.rs::MAX_IMAGE` | `libs/protocols/src/tests/metrics.rs::what_is_read_of_a_number_is_bounded` |
| Bytes of the name of a program from a file beside a number | `libs/protocols/src/metrics_reader.rs::MAX_FILE_NAME` | `libs/protocols/src/tests/metrics.rs::what_is_read_of_a_number_is_bounded` |

## Not limits

Constants whose name looks like a limit but that bound nothing a caller sends.

- `core/src/arch/x86_64/gdt.rs::TABLE_LIMIT`: the descriptor table's size less one, as the processor reads it.
- `core/src/arch/x86_64/gdt.rs::TASK_STATE_LIMIT`: the task state's size less one, as the processor reads it.
- `core/src/arch/x86_64/interrupts.rs::TABLE_LIMIT`: the interrupt table's size less one, as the processor reads it.
- `core/src/arch/x86_64/smp.rs::GDT_LIMIT`: the startup table's size less one, as the processor reads it.
- `libs/pci/src/lib.rs::PREFETCH_LIMIT_HIGH`: the offset of a bridge register.
- `libs/iommu/src/amd.rs::EXCLUSION_LIMIT`: the offset of an IOMMU register.
- `kernel/src/clock/tsc.rs::MAX_DIFFERENCE_PPM`: how far the TSC rate the hardware reports may be from the loader's measure and still be kept.
- `kernel/src/lib.rs::MAX_LINE`: the bytes a platform keeps of a line of the kernel until its end; a longer one is written all the same, in pieces, and the test platform refuses it.
- `libs/abi/src/lib.rs::MAX_ERROR_CODE`: the largest error code, which splits error results from handles and values.
- `user/src/tpm_chip/lockout.rs::MAX_TRIES`: the wrong auth values a TPM is told to take; the TPM counts and refuses them, as `user/src/tpm_chip/tests.rs::the_tpm_takes_max_tries_wrong_secrets_and_no_more` shows of one.
- `libs/tpm/src/certificate.rs::NV_BUFFER_MAX`: a TPM property code.
- `libs/hid/src/requests.rs::SET_HUB_DEPTH`: a USB request code.
- `libs/hid/src/lib.rs::READ_CAPACITY`: a SCSI command.
- `user/src/bin/block.rs::CAPACITY`: the offset of the disk's size in its virtio configuration.
- `libs/protocols/src/sample.rs::MAX_ITEMS`: a protocol built only for the tests of the generated code.
- `libs/wire/src/lib.rs::MAX_BODY`: `MAX_MESSAGE` less the header; the code holds a message to `MAX_MESSAGE`, whose row covers it.
