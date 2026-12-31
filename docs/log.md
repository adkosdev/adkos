# The log

A machine keeps what its programs tell of their work, how they ended and why, so
that a fault that somebody sees once can be understood later. It is always on, and
it stays on the machine: nothing sends it anywhere, and it leaves only when whoever
may read it exports it by hand. Two protocols, defined and not served yet:

- [`log`](../idl/log.adl): what a program writes. The session gives it to each one,
  through [`program`](../idl/program.adl).
- [`log_reader`](../idl/log_reader.adl): what a log holds, one entry after another,
  for the shell and for whoever may read it.

## Two logs that never mix

| Log | What goes there | Who reads it | Where it is kept |
| --- | --- | --- | --- |
| Of the machine | The base, and the capsules that run for nobody, such as a server | The owner, and a capsule to which the profile gives it | With the machine's own data |
| Of a person | Every program that runs for that person, with how it ended | That person alone, neither the owner nor an organization | Under that person's key, so it is locked with their files and goes with their account |

- The base decides which one by whom the program runs for. A program does not say
  it, and cannot write to the other.
- **A program that serves several people names none** in the log of the machine: no
  account, no file, no address of who asks. The base's own programs keep to this,
  and a review of a capsule that comes with the base looks for it.
- **Keys, passwords and texts of a person go in neither.** The base cannot tell
  them from any other text, so this is up to each program.

## What is the word of the base

Who wrote an entry, in which start of the machine and when are the word of the base.
What the entry says is that of the program, and may be false or meant to deceive
whoever reads it: a reader shows it apart, and without the characters that a
terminal obeys.

- **A program cannot push out what others wrote.** Each has a share of the room and
  of the entries in a second. What is past it is not kept, and one entry tells how
  much was `lost`.
- **What tells how a program ended needs no word of it.** A `crashed` entry comes
  from what the kernel saw.

## When a program fails

The entry has the cause, where in the program it was and who had called it. It has
no memory and no registers, as these hold keys and texts, and it says where the
program was in bytes from the start of its image, as an address would tell how its
memory is laid out. With the SHA-512 of the program's file and its symbols, which a
developer keeps or a package may bring, that gives the names and the lines.

When the kernel itself fails it can only leave little, in a place that is not
encrypted and that the firmware keeps. So a `panic` has the release, where in its
source it gave up and the calls before, and no text made while it ran.

## For whoever writes a program

| `log`, `tracing` | Here |
| --- | --- |
| Levels | `level` |
| Target | `topic` |
| Message | `text` |
| Fields, key and value | `fields` |
| Spans | `trace`, with the ids of [W3C Trace Context](https://www.w3.org/TR/trace-context/); what a span lasts is told in fields |
| `max_level`, `enabled` | `wanted` |

`write` never makes a program wait. If the channel is full the record is dropped and
counted, which the log then tells. A text that is too long is cut by the library,
which says so with a `…` at the end.

## Left open

Until it is served it may still change. It lacks:

- Metrics.
- What the owner did to the machine (`log audit`), and which program used a right
  such as the camera, each a new kind of entry.
- How much is kept and for how long, which the service sets once measured.
