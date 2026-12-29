# Clocks and the time of day

Three clocks, each for one thing. The kernel has one today, `CLOCK`, in
milliseconds since it started, and no machine sleeps yet, so it is both of the
first two. The third is a protocol, [`time`](../idl/time.adl), defined and not
served yet.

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
- **Lengths of time say if sleep counts.** Those that a program is given to do
  something do not count it, or it would wake with its time over.
- **A wait names its clock.** When the machine wakes, the waits of `boot` that ran
  out meanwhile end together, not one by one.
- **A wait does not wake the machine**, unless it is of `boot` and its program has
  the right to wake it, which its profile gives.
- **Dates are not for measuring**: the difference of two may be anything. A
  program that waits for a date reckons when that is on `boot`, and again when
  `time` tells `changed`.

The two clocks of the kernel tell programs the time only as finely as is safe:
a fine clock helps to learn the secrets of others from how long things take. Until
the kernel does so, a program can read the counter of the CPU
([known debt](debt.md#known-debt)).

## What a program is told by `std`

| `std::time` | Here |
| --- | --- |
| `Instant::now` | `monotonic` |
| `sleep`, `park_timeout`, `recv_timeout`, the timeouts of sockets | A wait of `monotonic` |
| `SystemTime::now` | Reckoned from the last `now` of `time` and from `boot`, asking again after `changed`. Without a channel to `time`, 1970-01-01, which no certificate takes for valid |
| Time zones, which `std` does not have | The zone is one of the [settings of the person](launch.md#settings-of-the-person), and `zones` tells what it means on a date |

`std` finds the channel to `time` among the objects lent, under the name
`adkos.time`, and `Command` lends it on.

## Left open

Until these are served they may still change. They lack:

- How the kernel tells `monotonic` and `boot` apart, in nanoseconds and without a
  call for each, and how a wait names its clock.
- Whom the time service asks for the time beyond the machine. It asks nobody that
  the owner did not allow.
- How the owner sets the time.
