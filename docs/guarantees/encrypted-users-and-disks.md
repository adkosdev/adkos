# Encrypted users and disks

Part of the [guarantees](../guarantees.md).

- A user key needs the password, the machine secret sealed in the TPM and
  the account's name:
  `libs/vault/src/tests.rs::the_user_key_needs_the_password_the_machine_secret_and_the_name`,
  `scenario keeps_users_encrypted_with_a_tpm`,
  `scenario keeps_users_sealed_with_a_crb_tpm`.
- The text of a `set` on a user, a new password, a wrong password and the
  password at an unlock, typed in the shell, never reach the serial port,
  and once the users are locked no copy of their text is left in the
  guest's memory, as text or as the display's glyphs, nor of a recovery
  key, a disk recovery code or a first unlock code, shown or typed:
  `scenario forgets_what_was_typed_as_a_secret`. Ending an account's
  session clears the screen and the display's grid.
  The shell wipes a line, its replies and what it printed once they are
  done, and the line editor leaves nothing past a line's end; a program
  wipes each message it encoded once it is sent, `users` wipes each request
  it served and `display` each line it drew, and the kernel wipes each
  message, and the bytes it reads from a program to queue or write them,
  when it frees them, and its console lines once written to the serial
  port, and before it moves them to a larger buffer:
  `libs/console/src/tests.rs::a_line_left_out_of_the_history_leaves_nothing_behind`,
  `libs/console/src/tests.rs::deleted_keys_leave_nothing_past_the_line`.
  Unlocking frees neither Argon2id's work area nor the stretched password
  with the machine secret, which would open the account without the
  password, before wiping them:
  `libs/vault/tests/freed_memory.rs::unlocking_frees_neither_the_stretched_password_nor_argon2s_memory_unwiped`.
  Nor does a TPM session free the auth value derived from the password, or
  what it seals, unwiped:
  `libs/tpm/tests/freed_memory.rs::a_session_frees_no_auth_value_or_sealed_secret_unwiped`.
  Argon2id's stack, which holds the stretched password, is wiped when it
  returns, and so is the stack of any other work done through `then_wiped`,
  as `users` does each request and the shell each line, so that no key they
  moved, shared with the TPM or hashed stays there:
  `libs/crypto/tests/wiped_stack.rs::the_stack_argon2id_used_is_wiped_when_it_returns`,
  `libs/crypto/tests/wiped_stack.rs::work_that_is_then_wiped_leaves_nothing_on_the_stack`.
  The memory of a program is wiped before it is free
  ([isolation](process-and-device-isolation.md)). The keys that a running
  service keeps are a row of [Known debt](../debt.md#known-debt).
- Without a TPM, where a copy of the disk is all that a search for its password
  needs, a new disk password has at least fourteen characters:
  `user/src/volume_desk/tests/renewing.rs::without_a_tpm_a_disk_password_needs_fourteen_characters`,
  `user/src/volume_desk/tests/renewing.rs::a_disk_without_a_tpm_keeps_a_shorter_password_until_it_is_changed`.
- The machine secret is sealed to the loader, the Secure Boot state, the
  boot options, the root key and the TPM's two indexes, so another loader or
  options cannot release it:
  `libs/tpm/src/tests.rs::the_seal_policy_binds_the_boot_and_both_indexes_with_no_options_and_pcr_15_reset`,
  `libs/tpm/src/tests.rs::the_seal_policy_requires_exactly_the_release_values`,
  `xtask/src/scenarios.rs::keeps_the_seal_from_another_loader_and_options`.
- Sealing the disk again revokes every older copy of its header, also for
  someone who knows its password:
  `user/src/volume_desk/tests.rs::a_reseal_revokes_every_older_copy_of_the_header`,
  `user/src/tpm_chip/tests.rs::every_story_ends_as_it_did_on_a_tpm`.
- An older copy of the header alone, put back on the disk, is refused before the disk
  is sealed again, so it costs no account its recovery key:
  `user/src/volume_mount/tests.rs::a_header_older_than_its_volume_is_refused`,
  `user/src/volume_desk/tests.rs::sealing_an_older_header_again_changes_nothing_in_the_tpm`.
- A volume checked against the boot counter that cannot record its next value, or
  whose disk refuses the header it is sealed again with, is
  served only with the recovery code, after a warning, and from then on nothing is
  written in it nor is the counter moved: an older copy is still found out, and
  changes that a copy put back would undo are refused. Accounts open
  only to be read, with their password or their recovery key, and wrong ones make them wait:
  `user/src/volume_mount/tests.rs::a_disk_that_refuses_writes_is_only_read_once_the_person_agrees`,
  `user/src/volume_mount/tests.rs::an_older_copy_is_no_less_out_of_step_on_a_disk_that_refuses_writes`,
  `user/src/volume_desk/tests/only_read.rs::a_volume_that_cannot_record_the_counter_is_only_read_with_the_recovery_code`,
  `user/src/volume_desk/tests/only_read.rs::a_password_replaced_on_a_volume_only_read_no_longer_opens_an_older_header`,
  `user/src/volume_desk/tests/only_read.rs::an_account_of_a_volume_only_read_shows_what_it_has_and_changes_nothing`,
  `user/src/account_desk/tests.rs::a_recovery_key_opens_an_account_of_a_volume_only_read_and_changes_nothing`,
  `user/src/volume_desk/tests/only_read.rs::wrong_passwords_wait_on_a_volume_only_read_too`,
  `user/src/volume_mount/tests.rs::a_disk_that_refuses_the_header_it_is_sealed_again_with_is_only_read`,
  `user/src/volume_desk/tests/only_read.rs::a_disk_that_does_not_store_its_new_seal_is_only_read`,
  `scenario reads_a_disk_that_takes_no_writes_with_a_tpm`,
  `scenario reads_a_disk_that_refuses_its_new_seal_with_a_tpm`.
- A volume not checked against the boot counter, as without a TPM, that takes no
  writes is only read too, with no code to type and a word from the shell, and
  no index of a TPM is then deleted, since its header may be an older one:
  `user/src/volume_mount/tests.rs::without_a_tpm_a_volume_that_takes_no_writes_is_only_read_unasked`,
  `user/src/volume_desk/tests/only_read.rs::without_a_tpm_a_volume_that_takes_no_writes_is_only_read_unasked`,
  `user/src/volume_desk/tests/only_read.rs::an_older_copy_only_read_with_its_code_deletes_no_index`,
  `scenario reads_a_disk_that_takes_no_writes_without_a_tpm`.
- With a TPM, a new disk password ends the one before, also on an older copy
  of the disk, and a power loss while it changes leaves one of the two and the
  recovery code (the console says when the TPM fails to forget the old one, and
  a device on a TPM's bus is a row of [Known debt](../debt.md#known-debt)):
  `user/src/volume_desk/tests/renewing.rs::an_older_copy_of_the_disk_does_not_bring_the_old_password_back`,
  `scenario survives_a_power_cut_changing_the_disk_password`,
  `user/src/volume_desk/tests/renewing.rs::power_lost_between_the_two_copies_leaves_the_new_password`,
  `user/src/volume_desk/tests/renewing.rs::a_secret_is_sealed_only_to_what_opened_it_on_this_boot`,
  `user/src/volume_mount/tests.rs::power_lost_at_any_write_of_a_new_header_leaves_one_that_opens`.
- Each file has its own key, and a changed or moved file fails to open:
  `libs/vault/src/home/tests.rs::a_changed_file_or_another_in_its_place_opens_nothing`.
- A password can change, and the old one stops opening the account:
  `scenario keeps_users_encrypted_with_a_tpm`.
- A server's generated secret opens its disk but does not prove the owner:
  `libs/vault/src/header/unlock.rs::a_servers_disk_secret_does_not_prove_the_owner`.
- Planned: a disk slot held for an organization opens the volume and never
  an account, since no account key can be derived from the volume key or from
  any slot, and every user sees at login that such a slot exists
  ([roadmap](../roadmap.md#stage-2-the-base-complete-in-qemu), item 10).
- Planned: removing a user or resetting the machine destroys a key held in
  the TPM, so their data becomes unreadable, but for a removed user's to whoever has
  their [recovery key](../authority.md#a-users-recovery-key) and can open the disk, the
  erasure row of [Known debt](../debt.md#known-debt).
- The disk opens only with the TPM and a typed secret, or the recovery code,
  never with the TPM alone or a weak secret:
  `libs/vault/src/header/slots/tests.rs::a_tpm_slot_needs_its_factor_and_the_machine_secret`,
  `libs/vault/src/header/slots/tests.rs::a_slot_without_the_tpm_needs_only_its_factor`,
  `libs/vault/src/disk_secret/tests.rs::a_password_needs_its_length_and_letters_and_a_digit_unless_it_is_long`,
  `libs/vault/src/header/tests.rs::a_header_is_read_back_and_proved_only_by_its_key`,
  `xtask/src/scenarios.rs::reboots_with_the_same_and_a_new_tpm`.
- A disk of an older format is refused, to be installed again:
  `libs/vault/src/header/disk/power_cuts.rs::what_a_disk_holds_is_told_by_its_start`.
- A volume's header, whatever is written to it, never panics its readers,
  and nothing in it, its sealed objects included, is trusted before its MAC
  holds under the volume key; a replacement cut by a power loss at any sector
  leaves the old header or the new one, and a cut setup is started again:
  `libs/vault/src/header/tests.rs::a_forged_newer_copy_gives_way_to_the_genuine_one`,
  `libs/vault/src/header/props.rs::a_cut_replacement_leaves_the_old_header_or_the_new_one`,
  `libs/vault/src/header/disk/power_cuts.rs::a_cut_setup_still_asks_for_a_setup`,
  `fuzz volume_header`.
- The volume is encrypted with AES-256-XTS and its blocks are authenticated
  against changes, moves and older copies:
  `libs/crypto/src/tests.rs::xts_matches_openssl_and_round_trips`,
  `libs/fs/src/v7/volume/tests.rs::a_block_changed_moved_or_put_back_is_refused`,
  `libs/fs/src/v7/volume/tests.rs::a_failed_commit_cannot_put_an_older_volume_in_force`,
  `libs/fs/src/v7/volume/tests.rs::a_failed_commit_cannot_drop_what_the_log_made_safe`,
  `xtask/src/scenarios.rs::refuses_a_plain_disk_in_place_of_the_encrypted_one`.
- A power cut loses nothing the shell answered `ok` to, at any flush of a run
  that makes, replaces, copies, moves and removes files over the NVMe, SATA
  and virtio drivers, with the writes since the flush before it all lost, all
  but one landed, or a sample of them landed, whole or in part; a disk that confirms flushes it did not do may lose files,
  but never shows one with content it never had:
  `scenario survives_a_power_cut_at_every_flush`.
- A disk is never in use with a recovery code nobody has: nothing is written to
  it until the person has typed the end of the code back. A power cut at any
  flush of the first setup leaves a disk that asks for it again or one that the
  code opens, and one while the disk is sealed to a new TPM leaves it sealed or
  as it was, with what the cut left in the TPM:
  `user/src/volume_desk/tests.rs::a_disk_is_not_written_until_its_code_is_typed_back`,
  `scenario survives_a_power_cut_in_the_first_setup_with_a_tpm`,
  `scenario survives_a_power_cut_sealing_to_a_new_tpm`. A cut while its
  password is changed leaves it with the old or the new one:
  `scenario survives_a_power_cut_changing_the_disk_password`.
- A new recovery code ends the one before on this disk, once its end is typed
  back and not sooner (a copy of the disk from before is a row of
  [Known debt](../debt.md#known-debt)):
  `user/src/volume_desk/tests/renewing.rs::a_new_recovery_code_replaces_the_old_one_only_once_its_end_is_typed`,
  `scenario keeps_users_encrypted_with_a_tpm`.
- Planned: Adiantum on CPUs without AES instructions, a row of
  [Known debt](../debt.md#known-debt).
- A disk that refuses to write a block of one header copy still opens with
  the other, and never loses the copy that is whole:
  `scenario opens_a_disk_with_a_worn_header_copy`,
  `scenario raises_no_release_a_worn_header_copy_does_not_take`,
  `libs/vault/src/header/disk/power_cuts.rs::a_worn_block_never_costs_the_header_the_other_copy_holds`,
  `libs/vault/src/header/disk/power_cuts.rs::a_refused_first_copy_leaves_the_other_untouched`.
