# Address space layout randomization

Part of the [guarantees](../guarantees.md).

- The loader places the kernel at a random address on a CPU with a hardware
  generator: `xtask/src/scenarios.rs::loads_kernel`.
- The kernel's heap, stacks and register pages slide by whole 2 MiB steps
  inside their room:
  `libs/bootinfo/src/lib.rs::slides_are_aligned_and_stay_inside_the_room`,
  `libs/bootinfo/src/proofs.rs::slides_are_aligned_and_stay_inside_the_room`.
- Layout randomness comes from the kernel's `ChaCha20` pool, seeded by
  `RDSEED`, `RDRAND` or credited counter jitter; with no generator and a
  counter that does not change, no program starts:
  `kernel/src/random.rs::layout_words_never_repeat_with_or_without_cpu_generators`,
  `kernel/src/random.rs::a_counter_without_jitter_gives_no_layout_word`.
- No two programs started at boot share a code or stack address:
  `kernel/src/lib.rs::user_check_detects_wrong_outcomes_leaks_hangs_and_fixed_layouts`,
  `xtask/src/scenarios.rs::boots_with`.
- The first program started at boot gets new code and stack addresses on
  each boot, and a program the kernel restarts gets a new stack on each run:
  `scenario moves_programs_on_every_boot`.
- The loader puts the physical window at a new address on each boot, read
  from the page tables through the QEMU monitor, so the guest prints none:
  `scenario moves_programs_on_every_boot`.
- The loader relocates only data that it then maps read only through the
  image, for the kernel too (CR0.WP), checked at boot through the running
  page tables (the physical window still maps those frames writable, a row
  of [Known debt](../debt.md#known-debt)):
  `adkos: check relocations read-only ok` in `xtask/src/scenarios.rs::boots_with`.
- A failed attempt to take a kernel lock without waiting leaves it with its
  holder, so two CPUs never change what it guards at once:
  `adkos: check locks ok` in `xtask/src/scenarios.rs::boots_from`,
  `checks=7` in `scenario shows_every_check_in_selftest`, and the Loom
  models of `loom/src/lock_tests.rs`, which also check that the next holder
  sees what the last one wrote and that interrupts come back as they were.
