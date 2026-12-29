# Starting programs

Four protocols, defined and not served yet. Today the shell starts programs
itself with a system call and gives them one text
([writing programs](programs.md)).

- [`launch`](../idl/launch.adl): a launcher, a shell or a program that runs
  others asks for one to be started. The session serves it
  ([capsules](capsules.md#session-and-launcher)).
- [`launch_program`](../idl/launch_program.adl): that program: what
  it is given before it starts, and how it ends.
- [`program`](../idl/program.adl): what the program itself asks for once it runs.
  It asks the session, on the channel that every program has to the one who
  started it, so the kernel knows nothing of arguments, variables or settings.
- [`byte_stream`](../idl/byte_stream.adl): a file or a pipe as its input
  or output.

A program starts with nothing but what it was given: it gets no variable,
directory or terminal of whoever asked for it unless that one says so, and no
path reaches further than the directory it was lent.

A capsule has rights that the one who asked for it may lack. So that nobody uses
them through it, as with the variables that make a program load or trust something
else, a capsule takes no variables, and arguments only if its manifest says
so. A program from a file has no rights but those of its client, and takes both.

## How much a program may be given

These are the least that a client may count on, and what is refused past them.
They become [limits](limits.md) with tests when they are served.

| What | How much | Past it |
| --- | --- | --- |
| Arguments and variables, names included | 256 KiB of text in 4096 pieces | `too_large` |
| Objects lent by name | 16 | `too_large` |
| Programs of one client that did not start | 4 | `full` |
| Channels lent and not closed, of all that come from one | 16 | `full` |
| Bytes that a pipe holds | 64 KiB | Less, or nothing, is written |
| Time from `stop` until the program is ended | 5 s | It is ended |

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
| `process::Command` | `launch`, with a file. A name with a `/` is a path from the directory; one without is looked up only among the objects lent, never in the directory, where anyone may have left a file of that name |
| What a `Command` inherits | `std` gives the program's own variables, directory and streams, as everywhere, unless told otherwise |
| `Stdio::piped`, `null`, a `ChildStdout` as input | `pipe`; no stream; the `byte_stream` as it is |
| `Child::wait`, `kill` | `ended` and `kill` of `launch_program` |
| `process::id`, `Child::id` | A number drawn at random when it starts, which nothing takes |
| `Command::exec`, `pre_exec`, signals, user and group | Do not exist |

`std` finds the channel to `launch` among the objects lent, under the name
`adkos.launch`; without it, `Command` fails. Names that begin with `adkos.` are kept
for this document, and `Command` never takes one for a program.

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
  busy, to silence the others. It learns no reason.
- Being busy puts off notices, downloads and work in the background. It never
  puts off what the base warns of (camera and microphone in use, battery,
  security), and a security fix for a day at most.

## Left open

Until these protocols are served they may still change. They lack:

- In `file`, a channel of its own to a file or a directory inside one, and a
  `byte_stream` of a file, without which a program cannot lend what it has.
- How a program gets what its profile lets it reach, such as the network. `lent`
  never is that.
- How a service leaves its port for its next version, so that nobody finds it
  closed. The port is an object that can be lent
  ([the network](network.md#starting-a-service-again)), but `program` has no
  call to leave it. `stop` already lets the old version finish the connections
  it has.
- What happens when a capsule that runs is started again, and how an app is told
  to save its state when the system puts it aside.
