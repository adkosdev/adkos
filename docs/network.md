# The network that programs reach

Four protocols, which `net` serves in part: of `internet` a connection to an
address or a name, a port for connections or for UDP, and the address of a name;
of the other three what a plain program needs to use them, over IPv4. The other
calls are answered as unknown, and what of these is not served fails as what is
not allowed or has no way to it ([Known
debt](debt/network-protocols-served-in-part.md)). Until the rest is, programs
get their network, and the shell uses it, through [`socket`](../idl/socket.adl),
IPv4 only and with numbers for ports and connections ([writing
programs](programs.md)).

- [`internet`](../idl/internet.adl): what a program may reach. Whoever holds it
  opens the other three.
- [`tcp`](../idl/tcp.adl): a connection.
- [`tcp_listener`](../idl/tcp_listener.adl): a port where connections come in.
- [`udp`](../idl/udp.adl): a socket for UDP.

Each socket is an object, a channel of its own. So a program can wait for it with
the others it waits for, and lend one connection, one port or, of a UDP socket,
one peer, without lending the network. A UDP socket lent without naming a peer
sends to any that the profile allows. A channel lent never does more than the one
it came from, and cannot use the memory that another lent.

## What there is not

- Raw sockets. What a program would need them for has a call of its own, such as
  `ping`. Capturing packets is for the owner of the machine and not here.
- TLS. The keys and the plain text stay in the program: the network service sees
  what any router would.
- TCP Fast Open, whose cookie follows a machine from network to network,
  Multipath TCP and the options of IPv4: little used, and where others had their
  worst faults.

## How much a program may have open

The profile gives each program its share. These are the least that a program with
a share may count on for each object. They become [limits](limits.md) with tests
when they are served.

| What | How much | Past it |
| --- | --- | --- |
| Connections that wait for one to take them, for each port | 128 | New ones are not answered, so the peer tries again |
| Bytes read ahead, and written and not sent yet, for each connection | 64 KiB each way at the start; more as the connection needs it, up to what the profile gives | The peer waits; `write` takes fewer |
| Messages that wait in a UDP socket | 256 KiB, each counted with 64 bytes more than its data; 16 KiB while those of all the sockets of the machine pass 1 MiB | The new ones are dropped, and counted |
| Regions of memory lent by one channel of a socket | 8 | `full`, `too_many` |
| Seconds that a port without channels waits for the next start | 60 | `refused` |
| Groups that a UDP socket is in | 16 | `too_many` |
| Channels lent and not closed, of all that come from one | 16 | `full`, `too_many` |
| `resolve` and `ping` of one channel without an answer | 8 | `full` |
| `write_from` and `send_from` of one channel without an answer | 64 | The service reads no more of that channel until it answers one |

A socket that nobody reads costs its own program memory, and no other's.

## `std` and `mio`

| `std::net` | Here |
| --- | --- |
| `TcpStream::connect` | `connect` for an address and `connect_name` for a name, then `ends` until it stops telling `opening` |
| `peek`, `shutdown(Write)` | `read` with `keep`; `finish` |
| `shutdown(Read)` | Nothing is told to the peer: `std` reads no more |
| `set_nodelay`, `set_ttl`, and what tells them | `tune`, with `gather` the opposite and `hops`; `options` |
| `try_clone` | `lend` |
| `TcpListener::bind`, `accept` | `listen`, with no `keep`; `accept`, waiting for `ready` when it tells `none` |
| `UdpSocket` | `udp`. `recv_from` with less room than the message drops the rest, as elsewhere, after `receive_into` if it is longer than one of these messages holds |
| `ToSocketAddrs` for a name | `resolve`, whose addresses may be connected to if the name may |
| `take_error` | What `ends` tells |
| `set_nonblocking`, the timeouts | `std` waits or not, and for how long: the service never does |

`mio` waits for the channel: its `Poll` tells a socket readable and writable at
each `ready`, and its users try again, as it asks them to do. The first `ready` of
a connection comes when it opened or failed. A program that opened a lane finds
its answers there without a system call.

| `io::ErrorKind` | Told by |
| --- | --- |
| `NotFound` | `not_found` |
| `PermissionDenied` | `refused` of `internet` and of `udp` |
| `InvalidInput` | `refused` of `tcp`; `too_long` when a `udp` sends |
| `AddrInUse`, `AddrNotAvailable` | `in_use`, `not_here` |
| `ConnectionRefused` | `rejected` |
| `ConnectionReset`, `BrokenPipe` | `reset`; `closed` |
| `TimedOut` | `timed_out` |
| `HostUnreachable`, `NetworkDown` | `unreachable`; `no_network` |
| `NotConnected`, `WouldBlock` | `opening`, for `ends` and for the rest; `none`, and `full` when a `udp` sends |
| `QuotaExceeded` | `full` of the others, `too_many`, `no_room` |

## Starting a service again

A service that opens its port with a `keep` can be started again, or replaced by
its next version, without anybody finding the port closed:

- If it fails, the port waits those seconds for its next start, which opens it as
  the first time and finds the connections that came meanwhile. Those that it had
  taken are lost.
- For a new version, both run for a while. The new one opens the same port and
  gets a channel of its own to it. Once it says that it is `ready`
  ([`health`](../idl/health.adl)), the old one is told `stop`
  ([starting programs](launch.md)), closes its channel and finishes the
  connections it has in the time that `stop` gives; the rest are lost. If the new
  one never is ready, the old one goes on.

No object passes from one version to the next, so one that was broken into leaves
none behind, and each start opens only what its profile allows then. A service
should ask for `accept` only when it is ready, since the two share what comes and
how many may be open. A version that changes the address or port, or is the first
with a `keep`, needs the old one stopped first.

A UDP socket has no `keep`: the next one binds the port when the old one has
closed it, and what comes in between is lost, as UDP may always lose it.

## Left open

Until these protocols are served they may still change. What is to be measured
first is a server with thousands of connections: with a lane and memory lent for
each one, little goes together. One lane and one loan for all the sockets of an
`internet` may be better.
