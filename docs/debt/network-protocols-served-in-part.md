# Network protocols served in part

Of `internet` only `connect`, `connect_name`, `resolve`, `listen` (without `keep`), `bind` and `lend` (only for the shell) are served, of `udp` only `send`, `receive` and `ready`, of `tcp_listener` only `accept` and `ready`, and of `tcp` only `ends`, `read`, `write`, `finish` and `ready`: no options, groups, lent memory, lanes nor sockets to lend, no more than one address of a name, no IPv6, no addresses of the machine for itself, no time to send at, no congestion told, and no messages longer than one packet or to all of a network. A UDP socket is open to every address, and a connection goes to any, as no profile says yet which ones a program may reach. Two calls of `socket` are left: a program asks the shell for its network with `network`, as no protocol says yet how it gets what its profile lets it reach, and the shell sets the name server with `server`, as the network has no settings yet. Up to 4 connections wait in a port and 16 KiB each way in a connection, less than what [the network](../network.md#how-much-a-program-may-have-open) says that a program may count on.

- Class: Minor
- Why: Whoever asks for what is missing is told so (an unknown method, or `refused`, `not_here`, `unreachable` or `too_long`), never believes that it was done
- Stage: 2 (item 6: the rest is served as programs need it, and `socket` goes with those two calls)
