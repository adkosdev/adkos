# Password attempts and unlock factors

Part of the [guarantees](../guarantees.md).

- Wrong passwords make each account wait longer, without locking out
  another, also on a full volume:
  `libs/vault/src/attempts/tests.rs::the_delay_starts_at_the_last_free_attempt_and_doubles_up_to_an_hour`,
  `libs/vault/src/attempts/tests.rs::trying_names_that_must_wait_never_locks_out_another`,
  `libs/vault/src/account/tests.rs::an_attempt_that_cannot_be_counted_is_not_tried`,
  `libs/vault/src/account/tests.rs::a_restarted_service_still_makes_the_next_attempt_wait`,
  `xtask/src/scenarios.rs::waits_after_three_wrong_passwords`,
  `scenario throttles_passwords_on_a_full_volume`.
- A secret that no slot could check, because `users` had no memory to
  stretch it, counts no attempt and the shell answers `error: unavailable`;
  one that any slot checked is wrong and counted, whatever memory is left:
  `libs/crypto/src/tests.rs::argon2id_without_its_memory_says_so`,
  `libs/vault/src/volume/tests.rs::no_memory_to_check_a_secret_is_not_a_wrong_secret`,
  `libs/vault/src/account/tests.rs::no_memory_to_check_a_password_counts_no_attempt`,
  `libs/vault/tests/scarce_memory.rs::a_guess_checked_once_is_wrong_whatever_memory_is_left`.
- A killed `users` is not restarted, so a crash cannot make it forget the
  wrong disk secrets and owner proofs it counts in memory:
  `kernel/src/lib.rs::a_killed_users_is_not_restarted_but_other_services_are`.
- The TPM's lockout counts wrong disk secrets, and it is reached through
  salted, encrypted sessions:
  `libs/tpm/src/tests.rs::the_lockout_limits_match_the_specification_encoding`,
  `libs/tpm/src/tests.rs::the_salt_session_key_and_mask_match_the_specification_with_sha256`,
  `libs/tpm/src/tests.rs::the_salt_session_key_and_mask_match_the_specification_with_sha384`,
  `libs/tpm/src/tests.rs::the_session_is_salted_and_encrypts_with_xor`.
- A recovery key resets the password and binds the account to a new machine
  secret after the TPM changed: `xtask/src/scenarios.rs::reseals_to_a_new_tpm`.
- The account's password replaces a lost recovery key, a wrong password is
  refused, and the old key then recovers nothing:
  `xtask/src/scenarios.rs::renews_the_recovery_key`.
- A changed PCR 7 seals the disk again only on a boot under exactly the
  keys enrolment staged, as the first after enrolment is, with the same
  loader in PCR 4 and an event log the TPM's PCR 7 vouches for, read
  whatever type each entry claims, showing Secure Boot on with the
  machine's own certificate as `PK` and `KEK` and the staged `db`, and
  that reseal keeps the enrolled key:
  `libs/secure-boot/src/tests.rs::secure_boot_on_with_our_keys_gives_the_enrolled_key`,
  `libs/secure-boot/src/tests.rs::secure_boot_off_or_another_pk_gives_no_key`,
  `libs/secure-boot/src/tests.rs::our_pk_under_another_kek_or_db_gives_no_key`,
  `libs/secure-boot/src/tests.rs::genuine_entries_cannot_be_hidden_behind_forged_ones`,
  `libs/secure-boot/src/tests.rs::the_configuration_must_end_with_the_separator_and_never_follow_it`,
  `libs/secure-boot/src/tests.rs::a_log_the_tpm_does_not_vouch_for_gives_no_key`,
  `libs/secure-boot/src/tests.rs::only_the_staging_key_authenticates_a_header`,
  `libs/tpm/src/tests.rs::a_boot_record_keeps_the_loader_apart`,
  `libs/tpm/src/tests.rs::a_secure_boot_keys_name_follows_from_its_modulus`,
  `xtask/src/scenarios.rs::reseals_after_enrolment`.
- A boot with Secure Boot off tells the owner how to enrol the machine's
  own key, a boot under other keys than the staged ones warns of them, and a
  boot under that key gives no warning:
  `scenario enrols_its_own_secure_boot_key_with_a_tpm`.
- Planned: FIDO2 keys and passkeys, a row of [Known debt](../debt.md#known-debt).
