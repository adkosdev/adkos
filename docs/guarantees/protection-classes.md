# Protection classes

Part of the [guarantees](../guarantees.md).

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
