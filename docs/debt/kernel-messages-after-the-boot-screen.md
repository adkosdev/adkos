# Kernel messages after the boot screen

The kernel's messages that explain a refused or limited boot (a CPU refused for its microcode, no IOMMU or one turned off in the firmware so no driver gets DMA, no TPM, a kernel panic) reach the screen only while the boot screen lasts, until `display` maps the framebuffer (see [boot](../boot/self-test.md#boot-screen)); later ones go only to the serial port, and only the installer's `check sys` tells the person how to turn the IOMMU or the TPM on in the firmware setup.

- Class: Minor
- Why: Nothing is left open, but someone without a serial cable cannot tell why a running machine misbehaves, which goes against security that does not depend on knowing how the system works
- Stage: 2 (item 11), with the refusal of machines without a TPM
