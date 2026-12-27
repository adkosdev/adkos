# adkfs limits and format 4

`adkfs` limits, and format 4 volumes keep an unkeyed directory hash; an entry stored under a trie slot its hash does not lead to is listed but never found, so neither it nor its directory can be removed.

- Class: Minor
- Why: Names chosen to collide slow one directory on old volumes only; new ones use a keyed hash; a misplaced entry needs a hostile unsealed image, which could as well be unmountable, and leaks nothing
- Stage: 2 (item 8)
