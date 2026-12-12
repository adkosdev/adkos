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

`cargo xtask limits`, part of `ci-fast`, fails when:

- a constant of `kernel`, `core`, `libs`, `user` or `boot` whose name marks
  a limit (`MAX_*`, `*_MAX`, `*LIMIT*`, `*_DEPTH`, `*CAPACITY`) is neither in
  a table nor under [Not limits](#not-limits);
- a listed constant does not exist;
- a named test does not exist, does not use its constant, or none of a
  row's tests reaches an absurd value: a type's `MAX`, or a count in
  millions written as `1_000_000`;
- the number of rows marked `Not tested yet` is not the number written in
  `xtask/src/limits.rs`, which may only fall.

A limit under another name is added by hand. Tests are named as in
[the guarantees](guarantees.md): `path::function`, `scenario name` or
`fuzz name`. A row without its extreme tests says `Not tested yet`, and
counts in [Known debt](debt.md#known-debt).


## Kernel: memory, processes and handles

| Limit | Constant | Tests |
| --- | --- | --- |
| Pages no charge may take, kept for the kernel itself | `kernel/src/process.rs::RESERVE_PAGES` | Not tested yet |
| A launched program's share of the free memory, one in this many pages | `kernel/src/process.rs::LAUNCH_SHARE` | Not tested yet |
| Pages in one heap allocation | `libs/abi/src/lib.rs::MAX_ALLOCATION_PAGES` | Not tested yet |
| Pages of one shared memory object | `libs/abi/src/lib.rs::MAX_SHARED_PAGES` | Not tested yet |
| Shared mappings one process holds | `libs/abi/src/lib.rs::MAX_MAPPINGS` | Not tested yet |
| Pages of one DMA buffer | `libs/abi/src/lib.rs::MAX_DMA_PAGES` | Not tested yet |
| Bytes of a program image a launch accepts | `libs/abi/src/lib.rs::MAX_IMAGE` | Not tested yet |
| Bytes of a signed program: the image and its signature | `kernel/src/process/launch.rs::MAX_SIGNED_IMAGE` | Not tested yet |
| Bytes of a user program's image in its address space | `core/src/user.rs::MAX_IMAGE` | Not tested yet |
| Bytes of entropy in one request | `kernel/src/random.rs::MAX_REQUEST` | Not tested yet |
| Pages of the TPM's command buffer | `kernel/src/tpm.rs::MAX_BUFFER_PAGES` | Not tested yet |
| Processors the kernel brings up | `core/src/arch/x86_64/gdt.rs::MAX_CPUS` | Not tested yet |
| Block devices the kernel hands to drivers | `kernel/src/lib.rs::MAX_BLOCKS` | Not tested yet |
| PCI capabilities walked in one device's list | `kernel/src/pci.rs::MAX_CAPABILITIES` | Not tested yet |
| PCI capabilities walked to read a switch's topology | `kernel/src/topology.rs::MAX_CAPABILITIES` | Not tested yet |
| PCI Express extended capabilities walked | `kernel/src/topology.rs::MAX_EXTENDED` | Not tested yet |
| Highest device address an AMD IOMMU domain maps | `libs/iommu/src/amd.rs::LIMIT` | Not tested yet |

## Kernel: channels and messages

| Limit | Constant | Tests |
| --- | --- | --- |
| Messages one sender keeps queued in one direction of a channel | `kernel/src/process.rs::CHANNEL_DEPTH` | Not tested yet |
| Bytes of one message, header included | `libs/abi/src/lib.rs::MAX_MESSAGE` | Not tested yet |
| Bytes of one message as the wire format encodes it | `libs/wire/src/lib.rs::MAX_MESSAGE` | Not tested yet |
| Bytes of one message's body | `libs/wire/src/lib.rs::MAX_BODY` | Not tested yet |
| Handles carried in one message | `libs/wire/src/lib.rs::MAX_HANDLES` | Not tested yet |

## Boot and trust

| Limit | Constant | Tests |
| --- | --- | --- |
| Entries of a staged update's header | `libs/secure-boot/src/staging.rs::MAX_ENTRIES` | Not tested yet |
| Bytes of a staged payload | `libs/secure-boot/src/staging.rs::MAX_PAYLOAD` | Not tested yet |
| Bytes of the TPM event log handed to the kernel | `libs/bootinfo/src/lib.rs::MAX_EVENT_LOG` | Not tested yet |
| Bytes of the loader the kernel accepts | `libs/bootinfo/src/lib.rs::MAX_LOADER` | Not tested yet |
| Digests in one event log entry | `libs/bootinfo/src/lib.rs::MAX_DIGESTS` | Not tested yet |
| Bytes of the framebuffer the boot screen maps | `libs/bootinfo/src/lib.rs::MAX_FRAMEBUFFER` | Not tested yet |
| Bytes of a device path the loader follows | `libs/gpt/src/device_path.rs::MAX_LEN` | Not tested yet |
| Entries of a partition table | `libs/gpt/src/lib.rs::MAX_ENTRIES` | Not tested yet |
| Boot slots the loader tries | `boot/src/slots.rs::MAX_SLOTS` | Not tested yet |
| xHCI capabilities the loader walks | `boot/src/usb.rs::MAX_CAPABILITIES` | Not tested yet |
| Bytes of the name of an event the loader measures | `boot/src/uefi.rs::MAX_EVENT_NAME` | Not tested yet |
| I/O APICs read from the ACPI tables | `libs/acpi/src/lib.rs::MAX_IO_APICS` | Not tested yet |
| Bytes of an SMBIOS table read | `libs/acpi/src/smbios.rs::MAX_TABLE` | Not tested yet |
| Bytes of an SMBIOS name kept | `libs/acpi/src/smbios.rs::MAX_NAME` | Not tested yet |
| ECAM regions of PCI segment 0 kept | `libs/acpi/src/lib.rs::MAX_SEGMENT_ZERO_REGIONS` | Not tested yet |
| Bytes of an endorsement key certificate read from the TPM | `libs/tpm/src/certificate.rs::MAX_SIZE` | `libs/tpm/src/certificate/tests.rs::the_read_buffer_is_at_least_one_byte_and_at_most_the_largest_certificate`, `libs/tpm/src/certificate/tests.rs::the_stored_size_is_read_only_from_a_written_index_of_a_sane_size` |

## Secrets and users

| Limit | Constant | Tests |
| --- | --- | --- |
| Key slots of an encrypted volume | `libs/vault/src/volume.rs::MAX_SLOTS` | `libs/vault/tests/limits.rs::a_header_holds_max_slots_and_no_more` |
| Bytes of an encrypted volume's header | `libs/vault/src/volume.rs::MAX_HEADER` | `libs/vault/tests/limits.rs::a_volume_header_stops_at_max_header` |
| Bytes of a volume's boot record | `libs/vault/src/volume.rs::MAX_BOOT` | `libs/vault/tests/limits.rs::records_stop_at_their_limits`, `libs/vault/tests/limits.rs::a_forged_record_past_its_limit_is_no_header` |
| Bytes of a release writer's name | `libs/vault/src/volume.rs::MAX_WRITER` | `libs/vault/tests/limits.rs::records_stop_at_their_limits`, `libs/vault/tests/limits.rs::a_forged_record_past_its_limit_is_no_header` |
| Bytes of a release writer's key blob | `libs/vault/src/volume.rs::MAX_WRITER_KEY` | `libs/vault/tests/limits.rs::records_stop_at_their_limits`, `libs/vault/tests/limits.rs::a_forged_record_past_its_limit_is_no_header` |
| Longest wait after wrong passwords, in milliseconds | `libs/vault/src/attempts.rs::MAX_DELAY` | `libs/vault/src/attempts/limits.rs::the_wait_stops_at_max_delay_whatever_the_count`, `libs/vault/src/attempts/limits.rs::a_clock_near_its_end_waits_without_overflowing`, `libs/vault/src/attempts/limits.rs::a_million_failures_keep_only_kept_names_and_no_wait_ends_early` |
| Wrong auth values the TPM takes before it refuses | `user/src/bin/users.rs::MAX_TRIES` | Not tested yet |
| Users unlocked at once | `libs/vault/src/keyring.rs::MAX_UNLOCKED` | Not tested yet |
| Bytes of a user name | `libs/vault/src/account.rs::MAX_NAME` | Not tested yet |
| Bytes of text one sealed item holds | `libs/vault/src/items.rs::MAX_ITEM` | Not tested yet |

## Storage

| Limit | Constant | Tests |
| --- | --- | --- |
| Bytes of a file name | `libs/fs/src/lib.rs::MAX_NAME` | `libs/fs/src/limits.rs::names_stop_cleanly_at_max_name` |
| Blocks of a volume | `libs/fs/src/lib.rs::MAX_BLOCKS` | `libs/fs/src/limits.rs::a_volume_past_max_blocks_is_refused_before_anything_is_written`, `libs/fs/src/limits.rs::a_superblock_claiming_max_blocks_or_more_mounts_only_with_its_bounds` |
| Bytes of a file | `libs/fs/src/lib.rs::MAX_FILE` | `libs/fs/src/limits.rs::files_stop_cleanly_at_max_file` |
| Blocks in one journal transaction | `libs/fs/src/lib.rs::MAX_TRANSACTION` | `libs/fs/src/limits.rs::a_write_of_ten_transactions_is_split_and_survives_a_remount`, `libs/fs/src/limits.rs::a_journal_descriptor_past_max_transaction_is_never_replayed` |
| Blocks of the journal | `libs/fs/src/lib.rs::MAX_JOURNAL` | `libs/fs/src/limits.rs::the_journal_never_passes_max_journal` |
| Bytes one block call moves | `libs/serve/src/block.rs::MAX_BYTES` | `libs/serve/tests/limits.rs::a_block_call_moves_up_to_max_bytes_and_refuses_more` |
| Disks the files service opens | `user/src/bin/files.rs::MAX_DISKS` | Not tested yet |
| Disks the installer lists | `user/src/bin/install.rs::MAX_DISKS` | Not tested yet |

## Drivers

| Limit | Constant | Tests |
| --- | --- | --- |
| Milliseconds a block transfer may take | `user/src/bin/block.rs::LIMIT` | Not tested yet |
| Milliseconds a block cache flush may take | `user/src/bin/block.rs::FLUSH_LIMIT` | Not tested yet |
| Milliseconds an NVMe command may take | `user/src/bin/nvme.rs::LIMIT` | Not tested yet |
| Milliseconds an NVMe cache flush may take | `user/src/bin/nvme.rs::FLUSH_LIMIT` | Not tested yet |
| Milliseconds an AHCI command may take | `user/src/bin/ahci.rs::LIMIT` | Not tested yet |
| Milliseconds an AHCI cache flush may take | `user/src/bin/ahci.rs::FLUSH_LIMIT` | Not tested yet |
| Milliseconds a network operation may take | `user/src/bin/net.rs::LIMIT` | Not tested yet |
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
| Records the shell lists | `libs/shell/src/lib.rs::MAX_RECORDS` | `libs/shell/tests/limits.rs::the_shell_lists_max_records_and_refuses_more` |
| Pending keys dropped in one call before a question | `user/src/input.rs::MAX_DROPPED` | Not tested yet |
| Entries of one directory the shell reads | `user/src/bin/shell.rs::MAX_LISTED` | Not tested yet |
| Bytes of a shell path from the root | `libs/shell/src/files.rs::MAX_PATH` | Not tested yet |
| Words of a system object, a program's arguments or a filter | `libs/shell/src/grammar.rs::MAX_WORDS` | Not tested yet |
| `field=value` arguments of a shell line | `libs/shell/src/grammar.rs::MAX_FIELDS` | Not tested yet |
| Objects lent with `with` | `libs/shell/src/grammar.rs::MAX_LENT` | Not tested yet |
| Filters of a pipeline | `libs/shell/src/grammar.rs::MAX_FILTERS` | Not tested yet |
| Bytes of one report record | `user/src/report.rs::MAX_TEXT` | Not tested yet |
| Bytes of an edited line | `libs/console/src/editor.rs::MAX_LINE` | `libs/console/src/limits.rs::an_edited_line_stops_at_max_line` |
| Columns of the console grid | `libs/console/src/lib.rs::MAX_COLUMNS` | `libs/console/src/limits.rs::the_grid_never_passes_max_columns_by_max_rows`, `libs/console/src/limits.rs::a_million_bytes_and_moves_stay_inside_the_grid` |
| Rows of the console grid | `libs/console/src/lib.rs::MAX_ROWS` | `libs/console/src/limits.rs::the_grid_never_passes_max_columns_by_max_rows`, `libs/console/src/limits.rs::a_million_bytes_and_moves_stay_inside_the_grid` |
| Numbers kept from one escape sequence | `libs/console/src/lib.rs::MAX_VALUES` | `libs/console/src/limits.rs::an_escape_sequence_keeps_only_max_values_numbers` |

## Protocols

| Limit | Constant | Tests |
| --- | --- | --- |
| Sectors in one block request | `libs/protocols/src/block.rs::MAX_SECTORS` | Not tested yet |
| Bytes of block data in one message | `libs/protocols/src/block.rs::MAX_DATA` | Not tested yet |
| Audio formats in one answer | `libs/protocols/src/audio.rs::MAX_FORMATS` | Not tested yet |
| Bytes of a compute device's name | `libs/protocols/src/compute.rs::MAX_NAME` | Not tested yet |
| Queues of a compute device | `libs/protocols/src/compute.rs::MAX_QUEUES` | Not tested yet |
| Bytes of serial data in one message | `libs/protocols/src/serial.rs::MAX_DATA` | Not tested yet |
| Bytes of a sensor's name | `libs/protocols/src/sensor.rs::MAX_NAME` | Not tested yet |
| Sensors in one answer | `libs/protocols/src/sensor.rs::MAX_SENSORS` | Not tested yet |
| Bytes of a path | `libs/protocols/src/file.rs::MAX_PATH` | Not tested yet |
| Bytes of a file name in a message | `libs/protocols/src/file.rs::MAX_NAME` | Not tested yet |
| Bytes of file data in one message | `libs/protocols/src/file.rs::MAX_DATA` | Not tested yet |
| Directory entries in one answer | `libs/protocols/src/file.rs::MAX_ENTRIES` | Not tested yet |
| Bytes of screen text in one message | `libs/protocols/src/screen.rs::MAX_TEXT` | Not tested yet |
| Bytes of an echo label | `libs/protocols/src/echo.rs::MAX_LABEL` | Not tested yet |
| Bytes of a program's arguments | `libs/protocols/src/process.rs::MAX_ARGUMENTS` | Not tested yet |
| Bytes of a fault description | `libs/protocols/src/process.rs::MAX_FAULT` | Not tested yet |
| Bytes of a volume header in a message | `libs/protocols/src/volume.rs::MAX_HEADER` | Not tested yet |
| Bytes of an account name | `libs/protocols/src/account.rs::MAX_NAME` | Not tested yet |
| Bytes of a secret | `libs/protocols/src/account.rs::MAX_SECRET` | Not tested yet |
| Bytes of a recovery code | `libs/protocols/src/account.rs::MAX_CODE` | Not tested yet |
| Bytes of a stored item | `libs/protocols/src/account.rs::MAX_ITEM` | Not tested yet |
| Bytes of stream data in one message | `libs/protocols/src/socket.rs::MAX_DATA` | Not tested yet |
| Bytes of one datagram | `libs/protocols/src/socket.rs::MAX_DATAGRAM` | Not tested yet |
| Bytes of a host name | `libs/protocols/src/socket.rs::MAX_NAME` | Not tested yet |
| Bytes of a sample name | `libs/protocols/src/sample.rs::MAX_NAME` | Not tested yet |
| Disks the installer offers | `libs/protocols/src/install.rs::MAX_DISKS` | Not tested yet |
| Bytes of a disk's name for the installer | `libs/protocols/src/install.rs::MAX_NAME` | Not tested yet |
| Bytes of a disk's kind for the installer | `libs/protocols/src/install.rs::MAX_KIND` | Not tested yet |
| Bytes of a device's text | `libs/protocols/src/device.rs::MAX_TEXT` | Not tested yet |
| Protocols one device offers | `libs/protocols/src/device.rs::MAX_PROTOCOLS` | Not tested yet |

## Not limits

Constants whose name looks like a limit but that bound nothing a caller sends.

- `core/src/arch/x86_64/gdt.rs::TABLE_LIMIT`: the descriptor table's size less one, as the processor reads it.
- `core/src/arch/x86_64/gdt.rs::TASK_STATE_LIMIT`: the task state's size less one, as the processor reads it.
- `core/src/arch/x86_64/interrupts.rs::TABLE_LIMIT`: the interrupt table's size less one, as the processor reads it.
- `core/src/arch/x86_64/smp.rs::GDT_LIMIT`: the startup table's size less one, as the processor reads it.
- `kernel/src/pci.rs::PREFETCH_LIMIT_HIGH`: the offset of a bridge register.
- `libs/tpm/src/certificate.rs::NV_BUFFER_MAX`: a TPM property code.
- `user/src/bin/xhci.rs::SET_HUB_DEPTH`: a USB request code.
- `user/src/bin/xhci.rs::READ_CAPACITY`: a SCSI command.
- `libs/protocols/src/sample.rs::MAX_ITEMS`: a protocol built only for the tests of the generated code.
