# Powerbox

Part of the [guarantees](../guarantees.md).

- A program started with a file reaches that file only, and one started
  without gets none: `xtask/src/scenarios.rs::runs_programs`,
  `kernel/src/process/tests.rs::launched_programs_receive_the_handles_they_are_given`.
