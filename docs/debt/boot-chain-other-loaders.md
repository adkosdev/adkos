# Boot chain, other loaders

Boot chain: Secure Boot runs only the machine's own loader once the owner clears the firmware's keys and turns Secure Boot on in its setup, a step no software can take for them.

- Class: Minor
- Why: Until then, anyone with the machine in hand can put another loader on the ESP; it does not unseal the machine secret (PCRs 4, 7 and 13 are sealed), but it can show a false password prompt and capture the password when the owner next types it, and a later boot with the real loader then opens the disk; the seal assumes the firmware measures each application it starts, as the TCG PC client profile requires
- Stage: Kept by design: firmware lets only someone at its setup clear its keys; `users` stages the signed loader and the `db`, `KEK` and `PK` writes, the loader enrols them in setup mode, and every boot that opens the disk says what to do until the machine runs under its own key ([Secure Boot](../secure-boot.md#enrolment))
