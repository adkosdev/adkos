# No page writable and executable

Part of the [guarantees](../guarantees.md).

- The kernel's code is read only and its data never runs:
  `scenario kernel_code_is_read_only`, `scenario kernel_data_is_not_executable`.
- No other mapping lets the kernel write its code or constants: the physical
  window, which maps all RAM, holds them read only:
  `adkos: check image read-only ok` in `xtask/src/scenarios.rs::boots_with`.
- A CPU without the no-execute bit does not boot:
  `scenario refuses_a_cpu_without_no_execute`.
- A program image with a segment both writable and executable is refused:
  `libs/elf/src/tests.rs::rejects_segments_that_are_both_writable_and_executable`.
- A program image with more than 64 program headers is refused, so checking
  its segments and relocations takes time linear in its size:
  `libs/elf/src/tests.rs::accepts_exactly_the_bound_of_program_headers`.
- The pages an image marks with `PT_GNU_RELRO`, where the linker puts constants
  that hold addresses such as tables of functions, are read only once the
  kernel has relocated them, and an image that marks a page it does not map is
  refused:
  `libs/elf/src/tests.rs::the_read_only_pages_go_from_the_first_touched_to_the_last_filled`
  and `user/src/bin/hello.rs`, which exits with an error if it can have one
  written, in `xtask/src/scenarios.rs::boots_with`.
- A program that writes to its own code is killed with a page fault:
  `xtask/src/scenarios.rs::boots_with`,
  `kernel/src/lib.rs::user_check_detects_wrong_outcomes_leaks_hangs_and_fixed_layouts`.
