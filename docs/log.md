# The log

A machine keeps what its programs tell of their work, how they ended and why, so
that a fault that somebody sees once can be understood later. It is always on, and
it stays on the machine: the base sends it nowhere. It leaves only when whoever may
read it exports it by hand, or when the owner signs a profile that gives a capsule
both the log of the machine and the network. Two protocols, defined and not served
yet:

- [`log`](../idl/log.adl): what a program writes. The session gives it to each one,
  through [`program`](../idl/program.adl).
- [`log_reader`](../idl/log_reader.adl): what a log holds, one entry after another,
  for the shell and for whoever may read it.

## Two logs that never mix

| Log | What goes there | Who reads it | Where it is kept |
| --- | --- | --- | --- |
| Of the machine | The programs of the base and the capsules that run for nobody, such as a server | The owner, and a capsule to which the profile gives it | With the machine's own data |
| Of a person | Every program that runs for that person, their session included, with how it started and ended | That person alone, neither the owner nor an organization | Under that person's key, so it is locked with their files and goes with their account |

- The base decides which one by whom the program runs for. A program does not say
  it, and cannot write to the other.
- **A program that serves several people names none** in the log of the machine: no
  account, no file, no address of who asks, and no `trace` that came with what they
  ask: it draws one of its own, as that one could join all that a person does.
- **Keys, passwords and texts of a person go in neither.** The base cannot tell
  them from any other text, so this is up to each program.

## What is the word of the base

Who wrote an entry, in which start of the machine and when are the word of the base.
What the entry says is that of the program, and may be false or meant to deceive
whoever reads it: a reader shows it apart, with control characters, line separators
and direction marks escaped.

- **An `id` alone names nobody.** Two publishers may use the same, so a reader shows
  which one it is when both are there. What a capsule started from a file or a
  script is shown as such, and never as the word of that capsule. The digest of the
  file is the word of the base, but its name is that of whoever started it.
- **When a thing was is told twice**: when the base learned of it, by which entries are
  in order, and when the program says that it was.
- **A capsule cannot push out what others wrote.** Each has a share of the room,
  however many programs it starts: once it is full, its own oldest entries go. It has a
  share of the entries in a second too: what is past it is not kept, and one entry tells
  how much was `lost`.
- **What a capsule starts from files has a share apart from its own**, and each file, by
  its digest, no more than a part of it. Many different files can still use it up.
- **A program cannot hide how it ended.** What the base writes of a capsule, such as
  that it started or failed, has a room of its own within the share, which nothing that
  a program says takes.

## When a program fails

A `crashed` entry comes from the kernel: the cause and where in the program it was.
Who had called it is read from the memory of the program, so it helps whoever looks for
a mistake and proves nothing. It has no memory and no registers, as these hold keys and
texts, and it says where the program was in bytes from the start of its image, as an
address would tell how its memory is laid out. With the SHA-512 of the program's file
and its symbols, which a developer keeps or a package may bring, that gives the names
and the lines.

A `panic` of Rust is no fault for the kernel: the program tells the file and the line
with `gave_up` and exits with the code that says so, for which the kernel starts a
service again.

When the kernel itself fails it can only leave little, in a place that is not
encrypted, that the firmware keeps and that another system started on the machine could
write. So a `panic` entry has the release, where in its source it gave up and the calls
before, and no text made while it ran; and whoever reads it holds all of it for a
hint, when it was included.

## For whoever writes a program

| `log`, `tracing` | Here |
| --- | --- |
| Levels | `level` |
| Target | `topic` |
| Message | `text` |
| Fields, key and value | `fields` |
| Spans | `trace`, with the ids of [W3C Trace Context](https://www.w3.org/TR/trace-context/); what a span lasts is told in fields |
| `max_level`, `enabled` | `wanted`: `info`, or less while whoever reads the log asks for it with `ask` |
| `panic!` | `gave_up`, by the panic handler |

A program does not wait for the answer of `write`. If the channel is full it drops the
record and counts it, which the log then tells. A text that is too long is cut by the library,
which says so with a `…` at the end.

## The numbers

Beside what they tell in words, programs tell numbers: how many requests, how long each
took, how much waits. They go through the same service and are parted in the same way.
Two protocols, defined and not served yet:

- [`metrics`](../idl/metrics.adl): what a program tells. It declares each number once,
  with its unit, keeps it itself and tells it only when it is asked, so to count costs
  an addition.
- [`metrics_reader`](../idl/metrics_reader.adl): the last reading of each, for whoever
  may read the log.

The service asks while somebody looks, no more often than each second, and otherwise now
and then, when the machine is awake anyway.

- **The base takes numbers of its own** of each run of a program: its time on the CPU,
  memory and messages. They have room of their own, as how a program ended does. Those
  of what runs for a person go only to that person.
- **How a number moves tells what a person does**, such as how fast they type. So in the
  log of the machine whatever moves with what people do is read again only once a minute:
  all the numbers of a program that serves people, also those that the base takes, and
  what all that runs for people takes together, which is one number. An owner still learns
  from it how busy the machine is, and so the one person who uses it.
- **A program that never answers holds nobody up**: the reader sees when each number is
  from, and which are of a program that ended.
- **A label never tells one person, file, address or request from another.** Each value
  of a label is one more number to keep, and a capsule has a share of them however many
  programs it starts.
- **How long things take is told by how many fell in each step**, not by a mean, which
  hides the slow ones. All programs share the same steps, so those of several can be added.

| OpenTelemetry | Prometheus | Here |
| --- | --- | --- |
| Counter that only goes up | Counter | `total` |
| UpDownCounter, gauge | Gauge | `level` |
| Exponential histogram, scale 2: step 0 is its zero count, and any other step `n` its bucket `n - 2` | Native histogram, schema 2: step 0 is its zero bucket, and any other step `n` its bucket `n - 1` | `spread` |

## Left open

Until it is served it may still change. It lacks:

- The numbers of before, to draw them over time: the reader has only the last of each.
- What the owner did to the machine (`log audit`), and which program used a right
  such as the camera, each a new kind of entry.
- How the kernel tells who called the code that failed, which needs programs built
  with frame pointers or the shadow stack of the CPU. Until then there is one frame.
- How much is kept and for how long, which the service sets once measured.
