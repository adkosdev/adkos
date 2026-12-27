# DMA at the handover

DMA at the handover: while the boot framebuffer is shown, a VT-d unit whose whole scope resolves to display controllers is left as the firmware set it, with any tables the firmware left, which may lie in memory the kernel reuses; AMD-Vi unity ranges (IVMD) are not mapped; the firmware's USB keyboard emulation stops at the handover, when the loader takes every xHCI and EHCI controller from it (OHCI and UHCI controllers are not taken).

- Class: Minor
- Why: Only the chipset's own display controller, trusted like the CPU at boot, can reach memory through the firmware's tables; the rest loses a device's DMA or the firmware keyboard
- Stage: 2 (item 6, when `display` gets its own driver and maps the reserved regions); 4 (item 20, USB keyboard in every driver)
