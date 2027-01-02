# Proofs and fuzzing

Part of the [guarantees](../guarantees.md).

- The handle table, rings and the wire decoder are
  proved for bounded inputs:
  `kernel/src/process/proofs.rs::contains_is_the_subset_relation`,
  `kernel/src/process/proofs.rs::close_frees_only_the_named_slot_and_its_handle_stays_closed`,
  `kernel/src/process/proofs.rs::memory_is_freed_once_after_its_last_reference`,
  `libs/ring/src/proofs.rs::hostile_shared_words_never_break_the_ring`,
  `libs/wire/src/proofs.rs::hostile_handles_never_break_the_decoder`.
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
- Whatever the header of a base slot says, which the loader reads before any
  signature, the kernel, the initrd and the loader it takes from it lie in
  order, apart, and inside the slot's partition:
  `libs/gpt/src/base_slot/proofs.rs::whatever_the_header_says_the_parts_lie_in_order_inside_the_slot`,
  `fuzz base_slot`.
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
- Any text typed as a device phrase is read or refused without a panic, and what is
  read is what its words say; any 256 bits are written as words that read as the same:
  `fuzz device_phrase`.
- A hostile Devicetree from the firmware never panics the kernel's reader,
  which keeps at most its limit of devices, each with registers that do not
  wrap or overlap, refuses a blob past its size or nesting, and reads 2 MiB
  of long property names in one pass:
  `fuzz devicetree_blob`,
  `kernel/tests/devicetree.rs::refuses_a_blob_nested_ten_times_max_nesting_or_a_million_deep`,
  `kernel/tests/devicetree.rs::reads_two_mib_of_long_property_names_in_one_pass`.
- Any bytes a peer sends as a request, an event or a reply of any protocol
  never panic the decoders the IDL generates, and whatever they accept
  encodes back to the same bytes and handles:
  `fuzz protocol_bytes`,
  `xtask/src/main.rs::hostile_bytes_reach_every_request_event_and_reply_of_every_protocol`.
  For every message without text, lists of more than 4 items or of items
  past 8 bytes, or a list beside an optional value, Kani proves the same for any body of up to 32
  bytes with up to two handles, at any level; the others are left to the
  fuzzer, as UTF-8 validation, large lists and lists beside optional values
  are too large for CBMC:
  `libs/protocols/src/block.rs::read_request`,
  `libs/protocols/src/socket.rs::listen_response`,
  `xtask/src/idl/tests.rs::every_message_that_cbmc_can_take_gets_a_kani_proof`.
- Whatever a hostile disk's partition table claims, a table copy the reader
  keeps has both copies of its entries and both headers outside the usable
  blocks, so writing a partition never overwrites a table and repairing a
  table never overwrites a partition:
  `libs/gpt/src/proofs.rs::a_kept_table_lies_outside_the_partitions`.
- Parsers, rings and services are fuzzed:
  `fuzz ring_ops`, `fuzz wire_echo`, `fuzz wire_hello`, `fuzz protocols`, `fuzz serve_account`,
  `fuzz serve_block`, `fuzz serve_block_queue`, `fuzz serve_directory`, `fuzz serve_internet`, `fuzz serve_program`, `fuzz serve_sealed`,
  `fuzz serve_socket`, `fuzz serve_time`,
  `fuzz fs_v7_structures`, `fuzz fs_v7_files`, `fuzz fs_v7_volume`, `fuzz net_frames`, `fuzz dns_answer`.
- A request whose bell does not ring is taken back from its ring, so the
  driver never does it later with the data of another, and a lane whose
  answer did not come takes no more calls:
  `libs/adkos/src/lane/tests.rs::a_bell_that_fails_never_lets_a_call_do_the_work_of_another`,
  `libs/adkos/src/lane/tests.rs::a_lane_whose_answer_never_came_takes_no_more_calls`,
  `loom/src/tests.rs::a_message_taken_back_never_comes_out`.
- Any text typed as a shell line never panics the parser of the
  [shell's grammar](../shell/grammar.md#grammar), and a line that parses reads back the
  same from the canonical form the parser writes:
  `libs/shell/src/grammar/tests.rs::written_back_lines_read_the_same`,
  `fuzz shell_line`.
- The filters never panic, whatever records a service or a program hands
  them, keep only records they were given and write each on one line, with
  its control characters escaped:
  `libs/shell/src/records/tests.rs::sorting_records_of_mixed_kinds_never_panics`,
  `libs/shell/src/records/tests.rs::a_record_is_written_on_one_line_without_control_characters`,
  `fuzz shell_records`.
