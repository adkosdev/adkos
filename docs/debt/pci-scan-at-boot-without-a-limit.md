# PCI scan at boot without a limit

At boot the kernel reads every PCI function's configuration space with no limit on the whole: up to 960 extended capabilities of each, and a device chooses how slowly it answers.

- Class: Minor
- Why: The work grows only with the functions the firmware gave buses to, but a hostile switch full of functions with looping capability lists costs up to 63 million reads and can delay the boot; it reaches no memory
- Stage: 4 (item 19): a budget of reads for each root port, past which its devices get no DMA
