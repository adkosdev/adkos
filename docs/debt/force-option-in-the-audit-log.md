# Force option in the audit log

`--force` on a destructive step is written to the console log as `audit: --force`, not to `log audit`.

- Class: Minor
- Why: The step still needs the person at the console to type it, and the console log keeps it
- Stage: 2 (item 10: SH-9 moves the record to `log audit` when the log service exists)
