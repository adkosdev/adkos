# Identity

Identity: a user is a name in `users`, not a random ID with a key pair; the shell is the only session, and each file has a key that its user's opens rather than being kept in a portable volume of the user's own; `users` answers the sessions opened first before the later ones, so one that floods it would delay them.

- Class: Minor
- Why: Accounts and their files are already apart and sealed; a user cannot yet move their data or be a principal of other services
- Stage: 2 (item 14: the session service)
