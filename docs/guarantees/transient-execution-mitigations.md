# Transient execution mitigations

Part of the [guarantees](../guarantees.md).

- Each CPU gets the mitigations its identification and microcode call for:
  `kernel/src/speculation.rs::a_recent_intel_cpu_gets_enhanced_ibrs_bhi_ibpb_and_verw`,
  `kernel/src/speculation.rs::an_old_intel_cpu_without_enhanced_ibrs_sets_ibrs_on_entry`,
  `kernel/src/speculation.rs::amd_cpus_open_to_retbleed_or_srso_get_ibpb_on_every_entry`,
  `kernel/src/speculation.rs::an_amd_cpu_open_to_tsa_clears_buffers_with_verw`,
  `kernel/src/speculation.rs::only_intel_cpus_without_rdcl_no_isolate_page_tables`,
  `scenario isolates_kernel_page_tables_on_intel`.
- On those CPUs a program can read every CPU's entry stack, so once a stub is
  done no general register of a program stays there, only the frame of the last
  return to user mode and the stack's header:
  `scenario keeps_no_registers_in_the_entry_pages`.
- System call numbers and handle indices are masked against Spectre v1:
  `kernel/src/speculation.rs::indexes_inside_the_bound_are_kept_and_the_rest_refused`.
- The kernel's code never jumps through a compiler jump table, so a system
  call number cannot pick the target of an indirect jump through one; every
  xtask build of the kernel checks its machine code:
  `xtask/src/jump_tables.rs::a_match_compiled_to_a_table_in_the_kernel_is_found`,
  `xtask/src/jump_tables.rs::only_the_precompiled_core_tables_and_other_indirect_jumps_pass`,
  `xtask/src/jump_tables.rs::output_without_kernel_code_fails`.
- SMT siblings stay offline:
  `kernel/src/cores.rs::with_two_threads_per_core_only_the_first_of_each_starts`,
  `kernel/src/cores.rs::the_boot_processors_sibling_stays_off_whichever_thread_boots`,
  `scenario keeps_smt_siblings_offline`.
- No program runs on a CPU that would leave the kernel open to it:
  `kernel/src/speculation.rs::user_code_runs_only_when_nothing_is_left_open`,
  `scenario runs_no_programs_on_a_cpu_without_branch_controls`.
- An exception, an NMI among them, that lands inside another entry, where the
  page tables and the stack may still be those of user mode, has a stack of
  its own, loads the kernel's page tables and repeats the barriers:
  `scenario reports_an_nmi_in_an_entry`,
  `scenario kills_only_the_program_an_nmi_interrupts`.
