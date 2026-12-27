# Boot log of the selftest option

The boot log of the `selftest` option: kept only with it, from after the kernel's page tables are set up, up to 256 KiB, and saved only to the reports zone of the first USB mass storage device found on the first controller that has one, sectors below 2 TiB reached with READ (10) and WRITE (10), once the log has been unchanged for 3 seconds or after 60.

- Class: Minor
- Why: Output past the limit is left out of the log, never written over; the serial console still gets it all. A write that finds the log's lock taken for too long (its own CPU holds it, as in a fault while copying, or a CPU died holding it) is left out and counted, and the next write that gets in, if any, notes how many bytes were lost; the note is cut short when the log is nearly full. Output after the report is saved is not in it, but for what follows a driver crashed on purpose, which a second report holds. Keys typed while a sector moves wait in a queue of 16 events, past which they are dropped; a stick that refuses SYNCHRONIZE CACHE has its report counted as saved without being asked why (REQUEST SENSE), so one whose cache fails to write out shows it as saved; a stick that stalls a bulk endpoint is not reset, so it refuses every later command
- Stage: 4 (item 20: USB mass storage mounted as a volume); 2 (item 10: logs always on)
