# net wakes 100 times a second

`net` waits at most 10 ms at a time while it drives a card, even with no client and nothing to send, so a machine with a card it drives wakes about 100 times a second when it has nothing to do; `input` and `xhci` do the same on a machine whose devices give them no interrupt, and every other service waits for its work. `rests_when_idle` boots with a card that no driver takes.

- Class: Minor
- Why: Only power: the machine stays as responsive, and its CPUs rest between these wakes
- Stage: 2 (item 12): `net` waits until the next moment its connections need, or for a frame
