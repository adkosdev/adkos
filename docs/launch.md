# Starting programs

Three protocols, defined and not served yet. Today the shell starts programs
itself with a system call and gives them one text
([writing programs](programs.md)).

- [`launch`](../idl/launch.adl): a launcher, a shell or a program that runs
  others asks for one to be started. The session serves it
  ([capsules](capsules.md#session-and-launcher)).
- [`launch_draft`](../idl/launch_draft.adl): that program while it is prepared.
- [`program`](../idl/program.adl): what the program itself asks for once it runs.
  It asks on the channel that every program has to the one who started it, so
  the kernel knows nothing of arguments, variables or settings.

A program starts with nothing but what it was given: it gets no variable,
directory or terminal of whoever started it unless that one says so, and no
path reaches further than the directory it was lent.

## How much a program may be given

These are the least that a client may count on, and what is refused past them.
They become [limits](limits.md) with tests when they are served.

| What | How much | Past it |
| --- | --- | --- |
| Arguments and variables, names included | 256 KiB of text in 4096 pieces | `too_large` |
| Objects lent by name | 16 | `too_large` |
| Objects kept for the next start | 16 | `full` |
| Drafts of one client that did not start | 4 | `full` |
| Time from `stop` until the program is ended | at least 5 s | it is ended |

Variables are no place for secrets: a program often hands its own to all those it
starts. A secret is lent as an object, by name.

## What a program is told by `std`

| `std` | Here |
| --- | --- |
| `env::args` | `arguments`. Text is UTF-8, so `args_os` gives the same |
| `env::vars` | `variables`, copied at the start; `set_var` changes the copy |
| `env::current_dir` | An error: the directory has no path. A relative path starts in `directory` |
| `env::current_exe` | An error |
| `io::stdin`, `stdout`, `stderr` | `stream`. One that is absent reads as ended, and what is written to it is dropped |
| `io::IsTerminal` | Whether the stream is a `terminal` |
| `process::Command` | `launch`, with a file found from the directory or lent; it copies the variables, the directory and the streams of the program unless told otherwise, as `Command` does everywhere |
| `Child::wait`, `kill` | The events of the `process` handle; ending the process with it |
| `Command::exec`, `pre_exec`, signals, user and group | Do not exist |

A pipe between two programs (`Stdio::piped`) is one more kind of stream, which
comes with its own protocol.

### Exit codes

The kernel tells an exit code of 64 bits. `process::exit(code)` gives the 32 bits
of its `i32` with zeros above, and `ExitStatus::code` reads them back as an
`i32`: -1 is told as `0xFFFF_FFFF`. A larger code, from a program without `std`,
is no success, and `code` tells none. A program that the kernel ended has none
either, and is no success; the text of its status says the cause.

## Settings of the person

`settings` tells the languages, formats, time zone, attention and energy, also to
services with no screen, and `changed` that some are others. What the zone means
on a date is in the zone data of the system, not here.

- Only the base sets the attention: a program cannot say that the person is
  busy, to silence the others. It learns that the person is, and not why.
- Being busy puts off notices, downloads and work in the background. It never
  puts off what the base warns of (camera and microphone in use, battery,
  security), and a security fix for a day at most.

## Replacing a service without closing its port

1. The service opens its port, makes a second handle to listen on it and leaves
   that one with `keep`.
2. When a new version starts, it finds the handle with `kept`, listens on it and
   says through [`health`](../idl/health.adl) that it is ready.
3. The old one then gets `stop`: it takes no new connection, and ends the ones
   it has within the time.
4. If the new one fails instead, the old one goes on, and the handle stays kept.

What is kept goes only to the same capsule of the same publisher, which
no other can start with something of its own in its place: `lent` tells what
came from whoever started it, `kept` what the service itself left.

## Left open

Until these protocols are served they may still change. A capsule that is
started again while it runs, and what an app does when the system puts it aside
(to save its state), are not defined yet.
