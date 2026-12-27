# Audit events a program chooses

Outside test mode a program still chooses which of the kernel's few audit events it causes and when, at most one line a second for each process it runs and the programs that process launched, together, and how each of its programs ends (exited or which CPU fault), one line each: a few bits a second through the serial line.

- Class: Minor
- Why: A program that already holds a secret can send it out past any network policy, a few bits a second; nothing it did not hold leaks. Since every program the user runs is launched by the shell, they share the shell's one line a second: one that causes an audit event every second hides the others' lines, though its own line still names it. The lines carry no number the program chooses, and the end of a launched program is told to its parent alone. Each line is sent with interrupts off under the one output lock, about 5 ms at 115200 baud, so at most one line a second per family of processes slows the kernel's other lines and that CPU's interrupts a little
- Stage: 2 (item 10), when audits go to the always-on log instead of the serial port
