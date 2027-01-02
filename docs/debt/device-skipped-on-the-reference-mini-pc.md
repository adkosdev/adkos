# Device skipped on the reference mini PC

On the reference Intel mini PC the device on root port 3 of its xHCI controller is skipped at its descriptors (`TimedOut`) on every boot from 9 December 2026 to 1 January 2027, when a report did not yet tell whether it was its device or its configuration descriptor, and its three attempts add 3.3 s to each start of the driver; the cause is not found and no scenario reproduces it.

- Class: Minor
- Why: That one device stays unused; the other ports and their devices work
- Stage: 4 (item 20), or earlier once the cause is found
