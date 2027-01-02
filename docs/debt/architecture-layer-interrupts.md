# Architecture layer, interrupts

Architecture layer, interrupts: `InterruptController` takes a device only as a PCI function, and a claimed interrupt stays claimed until reboot, also after its owner dies; a wired line that stays raised is not masked while its driver serves it, so `CONFIRM` keeps it from the driver but not from the CPU (the wired lines used, those of the keyboard controller and the serial port, are pulses unless the firmware says otherwise); without interrupt remapping any device that can write a message can raise any interrupt.

- Class: Minor
- Why: Nothing breaks while drivers are few and restart into the same claims, but a driver that restarts many times uses up the vectors, and `aarch64` devices outside PCI cannot claim one
- Stage: 2 (before the rewrites)
