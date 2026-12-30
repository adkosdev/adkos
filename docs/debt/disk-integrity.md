# Disk integrity

Disk integrity: sealed volumes are checked against a TPM counter that moves at every boot and, during one, after a password or an account is taken away and every 10 minutes while something is written, so a copy of the disk taken since it last moved still mounts after a power loss, or even just the journal of one commit (its superblock and blocks, put back, make every block read as at that commit or as corrupt). To spare the TPM, a machine that writes without rest anchors every 2 hours, or after up to 6 when four passwords or accounts were just changed. On a machine without a TPM any older copy mounts.

- Class: Minor
- Why: It needs the disk in hand and the power cut, and takes back minutes, at worst 6 hours; a counter moved on every write would wear the TPM's NV memory, and nothing else in a TPM outlasts a power loss. Anchors for ordinary writes apart from those for passwords and accounts would bring the 6 hours down to 2, and the most writes in ten years up from some 44,000 to 88,000; an anchor every 30 minutes would take some 175,000. A TPM may last only some 100,000 (Memoir, 2011), though one was measured to take 301,000 to 1,450,000 (Strackx, 2016)
- Stage: 2 (item 10): an orderly power off anchors the volume last, which leaves the window to a power loss alone
