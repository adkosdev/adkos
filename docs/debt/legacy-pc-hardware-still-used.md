# Legacy PC hardware still used

Legacy PC hardware still used: the PS/2 controller read by `input` at its fixed ports `0x60` and `0x64` wherever the FADT does not say there is none, since only the AML namespace (the `_CRS` of a `PNP0303` device) gives its ports, a firmware that sets the 8042 flag without the controller has its ports read for nothing, and one that clears it with the controller present loses its PS/2 keyboard, which only a USB keyboard then replaces; `input` can reset the machine through `0x64` until it has set the controller up, before it reads a key (the reference laptop's internal keyboard is PS/2, so it stays until another path exists, such as I²C-HID with the AML interpreter).

- Class: Minor
- Why: More code that can have flaws and assumes a PC of the past; it is probed and falls back safely
- Stage: 4 (item 19), where the AML interpreter is
