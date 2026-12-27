# Code scanning and unfilled secrets

Code scanning takes what `Secret::unfilled` returns for no constant, so a secret made with it and used without being filled is not reported as a hard-coded key.

- Class: Minor
- Why: Only the review sees such a use; every use today fills the buffer or returns its error first
- Stage: When the scanner can tell an overwritten buffer from one that is not
