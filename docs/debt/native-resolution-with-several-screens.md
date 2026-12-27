# Native resolution with several screens

The loader sets the native resolution only when exactly one output has an EDID, so a machine with several screens keeps the firmware's mode; it does not free the mode descriptions and handle lists the firmware allocates for it, which stay until boot services exit.

- Class: Minor
- Why: Text may show small on a screen with several outputs; the memory is a few small pool buffers the firmware reclaims at exit
- Stage: 2 (item 6), when `display` gets its own driver
