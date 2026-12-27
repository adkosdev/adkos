# Card's own MAC address

The network uses the card's own MAC address, once a program uses the network.

- Class: Minor
- Why: A network the machine joins can tell it apart from others and follow it from one network to the next; nothing is sent while no program uses the network; a UDP `send` before the first lease is refused at once rather than waiting for it, while connections and name lookups wait
- Stage: 2, with the card drivers that leave `net`: a random address per network, as other systems do
