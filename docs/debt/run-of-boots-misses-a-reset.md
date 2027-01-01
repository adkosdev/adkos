# Run of boots misses a reset

A run of boots in test mode (`selftest loop=<boots>`) writes to the stick only once `selftest` runs: a machine that resets by itself before, by a triple fault or a fault of the hardware or the firmware, boots again and the run goes on as if that boot had never been, so a report that says every boot went well may leave some out.

- Class: Minor
- Why: No program reaches the stick before the USB driver starts, and the firmware offers nothing common to every machine that says why it started; the time between the reports' `firmware-clock` shows a boot that is missing
- Stage: 2 (item 13): the loader counts the boots it starts
