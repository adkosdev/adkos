# The files that programs reach

Two protocols that no program is given yet: `files` answers them, on the channel
of the shell, for the whole volume but what belongs to `users`, and on those that
come from it. Until the shell lends them, programs use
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
| Those of a `directory` | Each whole or not there, in their order; all on the disk after its `sync` |
| `write` and `write_from` with `durable` | On the disk |
| Either without it, `resize`, `date` | Nothing is promised until the next `sync` that goes well |
| `sync` of a file | On the disk, all that was written to it before, and its name |
| `place` | The old bytes or the new ones, whole; with `durable`, the new ones |
| Anything to a file made with `aside`, also `sync` | Nothing of it is there until `place` |

A service may put more on the disk than it promises, and today's does: each call
that it answers is there. A disk that says that it
wrote and did not is out of what the base can promise
([known debt](debt.md#known-debt)).

A `sync` that failed is not forgotten: whoever had the file open is told, and is
told again, because what a later one says holds nothing for what was lost.

## How much a program may have open

These are the least that a program may count on. They become
[limits](limits.md) with tests, and are so already where they are answered.

| What | How much | Past it |
| --- | --- | --- |
| Channels open at once that come from one to a directory, unless `enter` said another number | [half of those that `files` lends](limits.md), as long as others leave them | `full` |
| Regions of memory lent by one channel of a file | 8 | `full` |
| Bytes that `read_into` or `write_from` moves in a call | 1 MiB | Fewer are read; `bad_value` to write |
| Names that changed and nobody took yet, in a directory that is watched | 64 | `lost`: list it again |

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
| `read_dir`, `create_dir`, `remove_file`, `remove_dir` | `list`, `make`, `remove` with its kind |
| `rename` | `move_to` with `replace`. A directory never takes the place of another |
| `write` | `open` with `make` and `empty`, and `write`. To have nobody see half of a file, a program uses `aside` and `place` |
| The name of a new file | As the program gives it. Those that [the file system](volume/adkfs.md) does not take, such as one with an accent written apart from its letter, fail |
| Permissions, links, `canonicalize` | Do not exist: they fail as unsupported, and only `readonly` tells whether `write` was given |

A file that is removed is gone for who has it open, which is told `gone`, unlike
on Unix, where it lives on until the last one closes it. A program that wants a
file nobody else sees asks for one with `aside` and never places it.

| `io::ErrorKind` | Told by |
| --- | --- |
| `NotFound` | `not_found`, `gone` |
| `PermissionDenied`, `InvalidInput` | `refused`; `bad_name`, `bad_value` |
| `AlreadyExists`, `DirectoryNotEmpty` | `exists`, `not_empty` |
| `NotADirectory`, `IsADirectory` | `not_directory`, `is_directory` |
| `ResourceBusy`, `QuotaExceeded` | `busy`, `full` |
| `StorageFull`, `ReadOnlyFilesystem`, `FileTooLarge` | `no_room`, `read_only`, `too_large` |
| `Other` | `failed` |

## Left open

Until programs are given these protocols they may still change. The code that
answers them does not know `aside`, `place` nor `stream` yet. It is not given the
time, so that a file that is written has the date 0 until `date` sets another,
and it lends [few channels](limits.md), since the answers that clients do not
read count as messages of `files` and not of who leaves them unread ([known
debt](debt.md#known-debt)). Who watches a directory is not told of what is
changed through `file`, which also passes over `alone`, until nobody uses that.
What comes later adds calls: copies that share their blocks, older versions of a
file, room set apart before it is written, holes, reading past the cache, and
moving a file from one directory that was lent to another.

The file system must first learn to keep files aside from one call to the next:
today it keeps one, within a call. Whether one that reads a file goes on with the
old bytes after it is replaced or removed depends on the copies that share
blocks.
