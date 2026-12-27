# Architecture layer, ports

Architecture layer, ports: system calls 10 and 11 read and write `x86_64` ports.

- Class: Minor
- Why: Nothing breaks on `x86_64`, but the two calls would stay in the stable ABI
- Stage: 2 (the stable ABI in part A)
