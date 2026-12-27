# Installer slot sizes

Installer: base slots take 1 GiB, or the booted slot's size if larger, fixed at install (`cargo xtask release` and the boot scenarios refuse a base over 512 MiB, so growth shows long before); the write path is checked by one scenario that installs and boots, with no host test of `install`'s binary and no scenario that cuts the power midway (the GPT is erased first and written last, so such a disk holds no partition).

- Class: Minor
- Why: A release larger than the slots cannot be staged into slot B, and the machine is installed again; a write-order mistake would show only on a real power loss
- Stage: 2 (item 10, with the rest of the installer)
