# Network protocols served in part

Of `internet` only `bind` is served, and of `udp` only `send`, `receive` and `ready`: no `connect`, options, groups, lent memory, lanes nor channels to lend, no IPv6, no addresses of the machine for itself, no time to send at, no congestion told, and no messages longer than one packet or to all of a network. A UDP socket is open to every address, as no profile says yet which ones a program may reach. `tcp` and `tcp_listener` are not served, so connections use `socket`.

- Class: Minor
- Why: Whoever asks for what is missing is told so (an unknown method, or `refused`, `not_here`, `unreachable` or `too_long`), never believes that it was done. Programs reach what they could reach through `socket`
- Stage: 2 (item 6: the rest is served as the shell and the programs move to these protocols, and `socket` goes then)
