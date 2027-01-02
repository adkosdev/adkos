# Parts of the volume format `files` leaves unused

`files` leaves parts of the format unused: what an older release wrote keeps the date 0; freed blocks are never discarded on the disk, since the disk drivers do not take the `discard` of `block_queue` yet; and a volume does not grow when its partition does, since nothing raises the length in the header.

- Class: Minor
- Why: No file is lost or shown to another user: a file may show no date until it is changed, an SSD wears faster on a disk that is almost full, and a larger partition needs a new setup to be used whole
- Stage: 2 (item 8): each with the service or request it needs
