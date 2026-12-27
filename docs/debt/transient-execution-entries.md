# Transient execution, entries

Transient execution, entries: an exception, an NMI among them, that lands inside another entry repeats its barriers (IBPB, the branch history clear), and maskable interrupts stay off until they have run, but no scenario sees the barriers run there: emulation shows only that the exception is handled.

- Class: Minor
- Why: A change that dropped them there would pass the tests; programs cannot raise NMIs
- Stage: 2 (item 12), with the `syscall` entry
