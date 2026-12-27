# Handle expiry

Handle expiry is not an exact cutoff, its sweep runs inside the timer interrupt, and `Shared` cannot tell an expiring handle.

- Class: Minor
- Why: A revoked mapping lives at most one more call or tick; the sweep costs latency and the fault hits only the program that mapped the handle
- Stage: 2 (item 7)
