# Identity and sessions

Part of the [guarantees](../guarantees.md).

- An account's files are reached only through the session `users` answers
  while it is unlocked, and the machine's own files not at all:
  `scenario keeps_users_encrypted_with_a_tpm`.
- Planned: a user as a random ID with a key pair, a session service outside
  the shell and a portable volume per user, the identity row of
  [Known debt](../debt.md#known-debt).
