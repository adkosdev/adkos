# xHCI limits

xHCI with at most eight devices per controller, no scenario for USB 3 hubs (QEMU's hub is USB 1.1) and devices below them addressed with the SuperSpeed speed id even when faster, at most 512 scratchpad pages (the specification allows 1023; the array that lists them fills one page), mass storage not mounted, a stick whose configuration is longer than 255 bytes not used, events polled every 10 ms when the driver gets no interrupt, a path no scenario runs; no scenario runs Evaluate Context, since QEMU's keyboard takes 8-byte control packets, nor a command that runs out of time (test mode aborts one it does not wait for), nor a second attempt at a device or the reset of a USB 2 port already enabled, since QEMU's devices answer the first and its controller's reset disables them; devices are found once, after a 200 ms settle, with no hot plug.

- Class: Minor
- Why: Devices are left unused, or a controller that asks for more scratchpad pages is refused; polling costs CPU time and up to 10 ms of key latency; a fault in Evaluate Context shows only on hardware, where it leaves the full-speed device unused; so does a fault in Disable Slot, where it leaves a device that missed its first request unused, and in the USB 3 hub path, where it leaves the hub's devices unused
- Stage: 4 (item 20)
