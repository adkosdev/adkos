# Architecture layer, Devicetree reader

Architecture layer, Devicetree reader: the kernel reads only nodes directly under the root, so a UART or a virtio device behind a bus (`simple-bus` with `ranges`) is left out and a `stdout-path` to one gives no console; of the registers it keeps, only the console's are checked against the firmware's memory map, as the virtio devices are only logged.

- Class: Minor while no driver maps a virtio device; critical before one does
- Why: QEMU's `virt` board puts every device under the root; other Arm boards need the bus read
- Stage: 2 (the check with the first virtio driver on `aarch64`; the bus with the first board that needs it)
