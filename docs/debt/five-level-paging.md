# Five-level paging

The loader hands over only from firmware that runs with 4-level paging: with 5-level paging on (`CR4.LA57`), as firmware may start a CPU with more than 48 bits of physical address, it stops with an error. Turning the fifth level off takes a step out of 64-bit mode, through 32-bit code and tables below 4 GiB, which the loader does not have. No scenario covers the refusal, since the OVMF builds the scenarios use keep four levels.

- Class: Minor
- Why: It refuses work: the machine does not boot until 5-level paging is turned off in its firmware settings, and the error says so
- Stage: 4 (item 19), with a scenario on firmware that keeps five levels
