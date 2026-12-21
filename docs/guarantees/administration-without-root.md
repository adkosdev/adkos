# Administration without root

Part of the [guarantees](../guarantees.md).

- The owner creates an account but never learns its password or recovery
  key: the account waits for its first unlock, where its user types the
  one-use code the owner was shown and sets their own password, and that
  code opens nothing afterwards:
  `xtask/src/scenarios.rs::proves_who_creates_and_removes_accounts`. An
  owner who can write the volume can still remove or replace an account,
  for instance by putting back a saved `pending` record and claiming it
  again, but that makes a new key: what the user sealed stays unreadable,
  and their password stops working, so they notice.
- An owner who types the one-use code before the user claims an account
  that is still empty: nothing of the user's is in it yet, and the user
  notices because their code no longer opens it:
  `xtask/src/scenarios.rs::proves_who_creates_and_removes_accounts`.
- Planned: administration as a capability asked for through the trusted
  path, and the device phrase of [authority](../authority.md), item 10 of the
  [roadmap](../roadmap.md#roadmap).
