# Boot chain, a new loader is not sealed to first

Boot chain: a new loader is not sealed to before it replaces the old one, and the event log the kernel gets lacks what the firmware measures after the loader copies it (its final events table, such as the exit from boot services).

- Class: Minor
- Why: A loader update, or a firmware update or anything else that changes the Secure Boot state or its databases, changes PCR 4 or 7, so every boot needs the disk recovery code and the accounts their recovery keys until the updater seals the disk to the new values; predicting PCR 7 for a reseal ahead of such a change needs the final events table
- Stage: 2 (item 11): the machine secret sealed to a new loader's measurement, and PCR 7 predicted, before an update replaces it, with the updater
