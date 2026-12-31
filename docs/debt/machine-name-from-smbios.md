# Machine name from SMBIOS

The machine's name reads the SMBIOS structure table only up to 64 KiB and keeps at most 128 bytes; a firmware clock that does not say its time zone is taken to be in UTC, one that keeps summer time apart from its zone is an hour off, and a clock that does not run is not noticed.

- Class: Minor
- Why: Only the name and date at the top of the log can come out shorter or less precise, the memory modules that a self-test counts be fewer, and the time stamp of the Secure Boot enrolment writes hours off, or stay at 2026-01-01 without a clock; that matters only when the owner clears `PK` alone and leaves a key signed later than the stamp, which the firmware may then refuse to replace, and clearing all the keys mends it
- Stage: Kept by design
