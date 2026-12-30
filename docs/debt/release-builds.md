# Release builds

Release builds: the payload builds the same in two checkouts at different paths and on a second machine with another system image, which the nightly compares, but both machines are GitHub's and install the same toolchain, told only by the commit `rustc` prints, which a tampered `rustc` could forge; a release build cannot take its packages from the sources archive, since it refuses the Cargo configuration that names it, so it needs crates.io or packages Cargo already holds; releases are not signed outside CI yet.

- Class: Minor
- Why: The payload is built and signed in CI, as before; a change made by the toolchain itself, or by whoever runs both machines, would go unnoticed
- Stage: 2 (item 11), before the first release is signed
