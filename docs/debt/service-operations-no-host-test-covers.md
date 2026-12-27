# Service operations no host test covers

No host test notices if `users`, the shell, `files` or `selftest` stops running an operation inside `protocol::within`: what is left of an operation is one value per process, and tests share one.

- Class: Minor
- Why: Only the bound on many calls together could go unseen; the limit of each call and `within` itself are tested
- Stage: 2 (AUD-3: the state of the `adkos` library behind a trait the tests implement)
