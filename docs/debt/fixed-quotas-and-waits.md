# Fixed quotas and waits

Quotas fixed for services started at boot; `WAIT` covers up to the handle quota and looks at every handle of its list on each call, and the programs of the base use it, not yet a wait set, whose registrations each take one handle of that quota; `kill` takes effect at the next system call or tick.

- Class: Minor
- Why: Bounded; the delay is at most one 10 ms tick and stays by design
- Stage: 2 (items 10 and 14: the profile sets the quotas of services started at boot); the `kill` delay stays by design
