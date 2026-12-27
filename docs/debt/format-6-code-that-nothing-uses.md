# Format 6 code that nothing uses

No service, image or scenario makes or opens a volume of format 6 of `adkfs` any longer, but its code is still in `libs/fs/src`, reached only by its own tests and `fuzz fs_image`.

- Class: Minor
- Why: It runs on no machine, and only costs reading and checks
- Stage: 2 (item 8): the change after the one that moves every volume to format 7 removes it
