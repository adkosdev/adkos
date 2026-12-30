# Parts of the volume format `files` leaves unused

`files` leaves parts of the format unused: every date is 0 but the ones that a program sets, which the next write takes back to 0, since `files` is not given the time; freed blocks are never discarded on the disk, since the `block` protocol cannot ask for it; a volume does not grow when its partition does, since nothing raises the length in the header; and the shell does not bring a typed name to Unicode normalization form C, so `files` refuses a new one typed decomposed.

- Class: Minor
- Why: No file is lost or shown to another user: files have few dates, an SSD wears faster on a disk that is almost full, and a larger partition needs a new setup to be used whole
- Stage: 2 (item 8): each with the service or request it needs
