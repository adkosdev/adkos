# No console without a display

Outside test mode a machine without a display has no console: the shell's lines reach neither the serial port nor a screen, and only a PS/2 or USB keyboard types into it, unseen.

- Class: Minor
- Why: It refuses work: a headless machine cannot answer a disk or account prompt, but nothing is shown or typed through the serial line
- Stage: 2 (item 10), with a server's install profile, its network unlock slot and the remote console
