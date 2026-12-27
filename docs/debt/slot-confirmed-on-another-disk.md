# Slot confirmed on another disk

`files` confirms a slot on trial whose token matches the booted slot's on any disk, and the loader now passes the token of every slot it boots, so a byte-for-byte copy of the boot disk attached during a boot can have its own slot on trial marked successful.

- Class: Minor
- Why: The copy's slot holds a release signed and at or above the floor, so the mark only keeps a trial from rolling back on that copy; nothing opens with it
- Stage: 2 (item 11: `files` confirms only on the disk the loader booted, which the updater tells it)
