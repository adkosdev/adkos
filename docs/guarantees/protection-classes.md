# Protection classes

Part of the [guarantees](../guarantees.md).

- Each class has its own key, and "only while unlocked" files close on lock
  while "after first unlock" files stay:
  `libs/vault/src/keyring/tests.rs::a_locked_account_keeps_only_its_kept_key`,
  `libs/vault/tests/keys_leave_wiped.rs::keys_that_leave_the_ring_leave_no_copy`,
  `libs/vault/src/home/tests.rs::an_item_opens_only_while_its_class_does`,
  `libs/vault/src/home/tests.rs::a_key_kept_by_another_file_does_not_open`,
  `fuzz vault_items`,
  `scenario keeps_users_encrypted_with_a_tpm`,
  `scenario keeps_users_sealed_with_a_crb_tpm`.
