# Release builds

Release builds: the payload builds the same in two checkouts at different paths and on a second machine with another system image, which the nightly compares, but both machines are GitHub's and install the same toolchain, told only by the commit `rustc` prints, which a tampered `rustc` could forge; releases are not signed outside CI yet.

- Class: Minor
- Why: The payload is built and signed in CI, as before; a change made by the toolchain itself, or by whoever runs both machines, would go unnoticed
- Stage: 2 (item 11), before the first release is signed
