# Firmware outside the seal

Firmware: the seal covers the loader (PCR 4), the Secure Boot state (PCR 7), our root key and the boot options, not the firmware's own PCRs 0 and 2 (PKfail, LogoFAIL).

- Class: Minor
- Why: It needs a firmware flaw and a way to reach the firmware
- Stage: 2 (item 11): the firmware's PCRs sealed through signed policies, so a firmware update does not ask for the recovery code
