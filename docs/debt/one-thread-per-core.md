# One thread per core

One thread per core: SMT siblings stay offline until core scheduling runs only threads of one process on a core at once.

- Class: Minor
- Why: Half the logical CPUs of an SMT machine are left unused
- Stage: 3 (item 17)
