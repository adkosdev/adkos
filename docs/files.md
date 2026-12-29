# The files that programs reach

Two protocols, defined and not served yet. Until they are, programs use
[`file`](../idl/file.adl), where a path names one lent file or, for the shell,
anything of the volume ([writing programs](programs.md)).

- [`directory`](../idl/directory.adl): a directory and what is below it.
- [`open_file`](../idl/open_file.adl): one file.

A program holds no path of the machine, only what it was lent: a directory, a
file, or both. From a directory it opens what is below, each time with the same
rights or fewer, and can lend that and nothing else. Rights are three: to read,
to write what files hold, and to arrange, which is to make, move and remove.
There is no owner, group or mode to check: who holds the channel may.

## What is kept when the power is cut

| Call | Once it is answered |
| --- | --- |
| Those of a `directory` | On the disk, whole. Of those not answered, either whole or not there |
| `write` with `durable`, and `write_from` | On the disk |
| `write` without it, `resize`, `date` | Nothing is promised until the next `sync` that goes well |
| `sync` | On the disk, all that was written to that file before |
| `place` | The new file is there, whole. Before, the old one, whole |

A service may put more on the disk than it promises. A disk that says that it
wrote and did not is out of what the base can promise
([known debt](debt.md#known-debt)).

A `sync` that failed is not forgotten: whoever had the file open is told, and is
told again, because what a later one says holds nothing for what was lost.

## How much a program may have open

These are the least that a program may count on. They become
[limits](limits.md) with tests when they are served.

| What | How much | Past it |
| --- | --- | --- |
| Channels open at once, of all that come from one that was lent | 64 | `full` |
| Regions of memory lent by one channel of a file | 8 | `full` |
| Names that changed and nobody took yet, in a directory that is watched | 64 | One empty name: list it again |

## `std`

| `std::fs` | Here |
| --- | --- |
| A relative path | A path from the `directory` of `program` ([starting programs](launch.md)). `std` takes `.` and `..` out of it, and one that goes above fails |
| An absolute path | Fails: a program knows none |
| `OpenOptions` | `open`, with `make`, `fresh`, `empty`; `append` is a `write` without `offset` |
| `File::sync_all`, `sync_data` | `sync` |
| `File::set_len`, `set_modified`, `metadata` | `resize`, `date`, `about` |
| `File::try_clone` | `lend`. The place of the file is of the program and shared by both, as elsewhere |
| `File::try_lock` | Fails as unsupported; `alone` when it is opened keeps others out |
| `read_dir`, `create_dir`, `remove_file`, `remove_dir`, `rename` | `list`, `make`, `remove`, `move_to` with `replace` |
| `write` | `aside`, `write` and `place`, so nobody sees half of it. A program that opens and writes itself chooses |
| Permissions, links, `canonicalize` | Do not exist: they fail as unsupported, and only `readonly` tells whether `write` was given |

A file that is removed is gone for who has it open, which tells `gone`, unlike on
Unix, where it lives on until the last one closes it.

| `io::ErrorKind` | Told by |
| --- | --- |
| `NotFound` | `not_found`, `gone` |
| `PermissionDenied`, `InvalidInput` | `refused`; `bad_name`, `refused` for a value out of range |
| `AlreadyExists`, `DirectoryNotEmpty` | `exists`, `not_empty` |
| `NotADirectory`, `IsADirectory` | `not_directory`, `is_directory` |
| `ResourceBusy`, `QuotaExceeded` | `busy`, `full` |
| `StorageFull`, `ReadOnlyFilesystem`, `FileTooLarge` | `no_room`, `read_only`, `too_large` |

## Left open

Until these protocols are served they may still change. What comes later adds
calls: copies that share their blocks, older versions of a file, room set apart
before it is written, holes, reading past the cache, and moving a file from one
directory that was lent to another.
