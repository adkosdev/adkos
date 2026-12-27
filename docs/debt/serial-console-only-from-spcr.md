# Serial console only from SPCR

Serial console only from the SPCR table, and keys from it only when the UART sits behind I/O ports with a PC-AT line: a machine whose firmware lists its UART only in the DSDT (as `PNP0501`) or the DBG2 table has no serial console, and a memory-mapped or MSI-only console UART takes no keys in test mode. A memory-mapped UART is reached through the physical window, uncached only through the firmware's MTRRs, and no scenario boots one (QEMU's PC has none); a UART that is a PCI function (the table's PCI fields are not read) goes silent if PCI sizing or a refused claim turns its decoding off; the table's parity and stop bits are not followed.

- Class: Minor
- Why: Diagnosis on such a machine goes through the screen and the test-mode report on the USB stick; nothing is left open
- Stage: 4 (item 19), where the AML interpreter finds `PNP0501` devices; the memory-mapped and PCI paths with the architecture layer (part A of stage 2), which also moves the 16550 code out of `x86_64`
