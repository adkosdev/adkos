# Clocks and the time of day

Three clocks, each for one thing. The kernel has one today, `CLOCK`, in
milliseconds since it started, and no machine sleeps yet, so it is both of the
first two. The third is a protocol, [`time`](../idl/time.adl), which the time
service answers to `files` and, through the shell, to programs
([boot](boot/services.md#time-of-day)).

| Clock | While the machine sleeps | For |
| --- | --- | --- |
| `monotonic` | Stops | How long work took, and how long to wait for it: `Instant` and every wait that asks for no other |
| `boot` | Goes on | What happens outside: when a connection or a lease runs out, and every moment that a message tells |
| Time of day | Goes on, and may jump, also back | Dates: of files, in certificates, for people |

The first two start at 0 with the machine, never go back and are the same for all
programs. `boot` is `monotonic` and the time slept.

- **Moments in messages are of `boot`**: when a key was typed, a sample taken
  or a frame shown. So all of them can be compared, whoever tells them, also from
  before a sleep.
- **A length of time does not count sleep** unless it says so, or a program would
  wake with its time over. Those that keep something safe or fresh do count it:
  until a handle expires, and for how long the addresses of a name hold.
- **A wait names its clock.**
- **A wait does not wake the machine**, unless it is of `boot` and its program has
  the right to wake it, which its profile gives.
- **Dates are not for measuring**: the difference of two may be anything. A
  program that waits for a date reckons when that is on `boot`, and again when
  `time` tells `changed`.
- **A reading of the time does not outlive a sleep.** If `boot` went further than
  `monotonic` since, the program asks for another.
- **What must know whether something ran out**, such as a certificate or a
  permission, asks `now` itself and refuses if nobody vouches for the time. A
  false date in the past makes everything valid.

The clocks of the kernel, and the moments in messages to programs, tell the time
only as finely as is safe: a fine clock helps to learn the secrets of others from
how long things take. All of them, and the waits, are rounded to one same step,
or the finest would tell what the others keep. A wait is rounded up, and the time
slept is counted in whole steps. The kernel tells the step, which only changes when
the machine starts, and no program counts on any. Until the kernel does so, a program can read the counter of
the CPU ([known debt](debt.md#known-debt)).

## What a program is told by `std`

| `std::time` | Here |
| --- | --- |
| `Instant::now` | `monotonic` |
| `sleep`, `park_timeout`, `recv_timeout`, the timeouts of sockets | A wait of `monotonic` |
| `SystemTime::now` | Reckoned from `boot` and the last `now` of `time`, after looking whether a `changed` came or the machine slept. It cannot tell whether anybody vouches for it. If the profile keeps the time from the program, 1970-01-01 |
| Time zones, which `std` does not have | The zone is one of the [settings of the person](launch.md#settings-of-the-person), and `zones` tells what it means on a date; one that is not there is taken for UTC |

`std` gets the channel to `time` from [`program`](../idl/program.adl).

## Left open

Until programs are served these they may still change. They lack:

- How the kernel tells `monotonic` and `boot`, both together and in nanoseconds,
  their step, and how a wait names its clock.
- What to do about `boot` being the same number for all programs: two that may not
  talk to each other can find out that they run on the same machine.
- How far from the truth the time that the owner sets is taken to be, and how it
  outlives the machine being off.
- Whom the time service asks for the time beyond the machine. It asks nobody that
  the owner did not allow.
