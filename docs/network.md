# The network that programs reach

Four protocols, defined and not served yet. Until they are, programs use
[`socket`](../idl/socket.adl), IPv4 only and with numbers for ports and
connections ([writing programs](programs.md)).

- [`internet`](../idl/internet.adl): what a program may reach. Whoever holds it
  opens the other three.
- [`tcp`](../idl/tcp.adl): a connection.
- [`tcp_listener`](../idl/tcp_listener.adl): a port where connections come in.
- [`udp`](../idl/udp.adl): a socket for UDP.

Each socket is an object, a channel of its own. So a program can wait for it with
the others it waits for, and lend one connection or one port without lending the
network. A channel lent never does more than the one it came from, and what it
holds counts for that one too.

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
| Bytes read ahead, and written and not sent yet, for each connection | 64 KiB each way | The peer waits; `write` takes fewer |
| Messages that wait in a UDP socket | 64 KiB | The new ones are dropped, and counted |
| Regions of memory lent to a socket | 8 | `full`, `too_many` |
| Groups that a UDP socket is in | 16 | `too_many` |
| Channels lent and not closed, of all that come from one | 16 | `full`, `too_many` |
| Calls of one channel without an answer | 16, besides those of its lane | The service reads no more until it answers |

A socket that nobody reads costs its own program memory, and no other's.

## `std` and `mio`

| `std::net` | Here |
| --- | --- |
| `TcpStream::connect` | `connect` for an address and `connect_name` for a name, then `ends` until it stops telling `opening` |
| `peek`, `shutdown(Write)` | `read` with `keep`; `finish` |
| `shutdown(Read)` | Nothing is told to the peer: `std` reads no more |
| `set_nodelay`, `set_ttl` | `tune`, with `gather` the opposite and `hops` |
| `try_clone` | `lend` |
| `TcpListener::bind`, `accept` | `listen`; `accept`, waiting for `ready` when it tells `none` |
| `UdpSocket` | `udp`. `recv_from` with less room than the message drops the rest, as elsewhere |
| `ToSocketAddrs` for a name | `resolve` |
| `set_nonblocking`, the timeouts | `std` waits or not, and for how long: the service never does |

`mio` waits for the channel: its `Poll` tells a socket readable and writable at
each `ready`, and tries again, as it asks its users to do. A program that opened a
lane finds its answers there without a system call.

| `io::ErrorKind` | Told by |
| --- | --- |
| `PermissionDenied` | `refused` of `internet` and of `udp` |
| `InvalidInput` | `refused` of `tcp` |
| `AddrInUse`, `AddrNotAvailable` | `in_use`, `not_here` |
| `ConnectionRefused` | `rejected` |
| `ConnectionReset`, `BrokenPipe` | `reset`; `closed` |
| `TimedOut` | `timed_out` |
| `HostUnreachable`, `NetworkDown` | `unreachable`; `no_network` |
| `NotConnected`, `WouldBlock` | `opening`, for `ends` and for the rest; `none`, and `full` when a `udp` sends |
| `QuotaExceeded` | `full` of the others, `too_many`, `no_room` |

## Starting a service again

A service lends a second channel to its port with `lend`, and the next version
takes connections from it while the old one finishes those it has. The port stays open
in between, and the connections that come wait. How a service leaves
that channel for its next version is still missing in `program`
([starting programs](launch.md#left-open)).
