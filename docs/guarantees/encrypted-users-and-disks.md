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
  returns:
  `libs/crypto/tests/argon2_stack.rs::the_stack_argon2id_used_is_wiped_when_it_returns`.
  `users` and the shell wipe the stack they worked on after each request and
  each line in the same way, so no key they moved, shared with the TPM or
  hashed stays there. What a program held is wiped when it ends
  ([isolation](process-and-device-isolation.md)). The keys of the open disk
  stay in `files` until the machine stops, and the "after first unlock" key
  of an account in `users`.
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
  ([roadmap](../roadmap.md#stage-2-the-base-complete-in-qemu), item 10).
- Planned: removing a user or resetting the machine destroys a key held in
  the TPM, so their data becomes unreadable, the erasure row of
  [Known debt](../debt.md#known-debt).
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
  `libs/fs/src/tests.rs::an_older_block_or_tree_node_fails_to_read_0`,
  `libs/fs/src/tests.rs::an_older_block_or_tree_node_fails_to_read_1`,
  `libs/fs/src/tests.rs::an_older_block_or_tree_node_fails_to_read_2`,
  `libs/fs/src/tests.rs::an_older_block_or_tree_node_fails_to_read_3`,
  `xtask/src/scenarios.rs::refuses_a_plain_disk_in_place_of_the_encrypted_one`.
- Planned: Adiantum on CPUs without AES instructions, a row of
  [Known debt](../debt.md#known-debt).
