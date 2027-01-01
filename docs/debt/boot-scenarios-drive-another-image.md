# Boot scenarios drive another image

Boot scenarios drive an image built with the `scenarios` feature, which makes the serial port a full console, takes the test options (`fault=`, `stress`, `one-cpu`, `echo`, and `refuse-frame=<n>`, which refuses once the page or page table of that number that programs take) and lets the shell run the test programs outside test mode, and adds `shout`, `fetch`, `crowd` and `echo` to the boot archive; the image that ships is built without it and only `keeps_the_serial_port_quiet` and `runs_no_dma_probe` boot it.

- Class: Minor
- Why: The feature changes only whether the kernel passes programs' console lines and the serial port to `input`, takes the test options, starts the test programs and runs the DMA probe, all covered by host tests; everything else the scenarios check is the same code
- Stage: 2 (item 11), when scenarios type on the keyboard and read the screen
