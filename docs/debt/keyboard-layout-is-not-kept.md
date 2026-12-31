# Keyboard layout is not kept

Each boot starts in the US layout, also to ask for the password of the disk, and no hidden prompt shows the layout: a password set after `set dev input layout=es` that has signs in other places on the two keyboards opens nothing when the same keys are pressed at the next boot. The shell says so when the layout is set. The keys typed while a program runs are read in the layout of that moment, even after a line that changes it, and on a keyboard that sends the right alt with Ctrl, the right alt with C stops the program and with any other key that has no sign for it writes nothing.

- Class: Minor
- Why: The password still opens the disk typed as on a US keyboard, and so does its recovery code
- Stage: 2 (the layout kept with the disk, and shown where a password is asked for)
