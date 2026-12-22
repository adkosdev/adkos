# Cryptography

Part of the [guarantees](../guarantees.md).

- Signatures pair ML-DSA-65 with Ed25519 and both must verify; the root of
  trust adds SLH-DSA:
  `libs/sign/src/tests.rs::either_broken_half_rejects_the_signature`,
  `libs/sign/src/tests.rs::root_signatures_need_all_three_algorithms`.
- The chain lengths, FORS leaves and hypertree positions SLH-DSA
  verification derives from any digest fall within FIPS 205's ranges, so no
  step underflows and no checksum or position is truncated:
  `libs/sign/src/slhdsa/proofs.rs::chains_stay_inside_their_length`,
  `libs/sign/src/slhdsa/proofs.rs::fors_leaves_stay_inside_their_tree`,
  `libs/sign/src/slhdsa/proofs.rs::hypertree_indices_stay_inside_their_tree`.
- The primitives, ours and those of the crates behind our modules, match official vectors:
  `libs/sign/src/tests.rs::ed25519_matches_rfc_8032`,
  `libs/sign/src/tests.rs::sha384_matches_the_nist_examples`,
  `libs/crypto/src/tests.rs::aes_256_matches_openssl_and_decrypts`,
  `libs/crypto/src/tests.rs::argon2id_matches_the_reference_implementation`,
  `libs/crypto/src/p256/tests.rs::agrees_with_rfc_5903`,
  `libs/crypto/src/tests.rs::aes_128_matches_fips_197`,
  `libs/crypto/src/aes/tests.rs::cfb_follows_its_definition_for_every_length`.
- No branch and no memory address in AES, the sealing AEAD, tag comparison,
  HMAC, the hashes and Ed25519 signing depends on a secret, on any CPU:
  `libs/crypto/tests/secret_flow.rs::the_aes_256_key_schedule_follows_no_key`,
  `libs/crypto/tests/secret_flow.rs::sector_encryption_follows_no_key_or_data`,
  `libs/crypto/tests/secret_flow.rs::cfb_follows_no_key_or_data`,
  `libs/crypto/tests/secret_flow.rs::sealing_follows_no_key_or_data`,
  `libs/crypto/tests/secret_flow.rs::tag_comparison_follows_no_tag`,
  `libs/crypto/tests/secret_flow.rs::hmac_follows_no_key`,
  `libs/crypto/tests/secret_flow.rs::hashes_follow_no_input`,
  `libs/crypto/tests/secret_flow.rs::ed25519_signing_follows_no_seed`.
- AES, the sealing AEAD, tag comparison, HMAC, the hashes, P-256 and
  Ed25519 signing take the same time for every secret input, measured
  every night on the runner's CPU:
  `libs/crypto/tests/timing.rs::the_key_schedule_takes_the_same_time_for_every_key`,
  `libs/crypto/tests/timing.rs::sector_encryption_takes_the_same_time_for_every_key`,
  `libs/crypto/tests/timing.rs::sealing_takes_the_same_time_for_every_cipher_key`,
  `libs/crypto/tests/timing.rs::tags_compare_in_the_same_time_wherever_they_differ`,
  `libs/crypto/tests/timing.rs::hmac_takes_the_same_time_for_every_key`,
  `libs/crypto/tests/timing.rs::hashes_take_the_same_time_for_every_secret`,
  `libs/crypto/tests/timing.rs::p256_keys_take_the_same_time_for_every_secret`,
  `libs/crypto/tests/timing.rs::ed25519_signs_in_the_same_time_for_every_seed`.
- Not tested: the timing of Argon2id, ML-DSA and SLH-DSA signing, a row of
  [Known debt](../debt.md#known-debt).
- Users, files and disks use 256-bit symmetric keys:
  `libs/crypto/src/tests.rs::aes_256_matches_openssl_and_decrypts`,
  `libs/crypto/src/tests.rs::xts_matches_openssl_and_round_trips`,
  `libs/crypto/src/tests.rs::sealed_data_opens_only_unchanged_with_the_same_key`.
- Planned: 256-bit tags for sealed `adkfs` volumes, and AES-256 and SHA-384
  on every TPM, the post-quantum row of [Known debt](../debt.md#known-debt).
- The TPM is never the only guard of a key, and its seal records the bank
  and cipher it used:
  `libs/vault/src/volume/tests.rs::no_slot_opens_with_the_tpm_alone_or_a_weak_pin`,
  `libs/tpm/src/tests.rs::sealed_blobs_carry_their_profile_and_the_pinned_name`,
  `libs/tpm/src/tests.rs::the_session_is_salted_and_encrypts_with_xor`.
- Planned: key exchange with X25519 and ML-KEM-768, with TLS in item 9 of
  the [roadmap](../roadmap.md#roadmap).
