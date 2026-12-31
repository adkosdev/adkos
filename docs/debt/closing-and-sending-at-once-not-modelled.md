# Closing and sending at once not modelled

No model tries every order in which several CPUs close, send, take back and revoke the same handle or channel. None can happen yet: each system call runs whole under the one kernel lock, `SYSTEM`.

- Class: Minor
- Why: A model of one lock would prove nothing about the code that replaces it
- Stage: 2; the change that splits `SYSTEM` brings a Loom model of these orders, and does not land without it
