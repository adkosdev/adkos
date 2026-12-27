# Architecture layer, vector state

Architecture layer, vector state: the layer saves no vector state, so every CPU keeps x87, MMX, SSE and AVX off (and PKRU and the FS and GS base instructions) and a program that uses them is killed; programs that need them wait for the layer to save that state, which must start by clearing the registers the loader, built with SSE, left on the boot CPU; the scenario shows the fault on the CPU the program ran on, and the AVX path is not tested since QEMU's default CPU has none.

- Class: Minor
- Why: Programs built with SSE or AVX cannot run yet
- Stage: 2 (before the rewrites)
