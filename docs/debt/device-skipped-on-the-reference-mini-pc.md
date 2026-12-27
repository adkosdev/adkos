# Device skipped on the reference mini PC

On the reference Intel mini PC the device on root port 3 of its xHCI controller is skipped at its descriptors (`TimedOut`) on every boot since 9 December 2026; the cause is not found and no scenario reproduces it.

- Class: Minor
- Why: That one device stays unused; the other ports and their devices work
- Stage: 4 (item 20), or earlier once the cause is found
