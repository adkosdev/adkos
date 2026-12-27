# TPM interfaces at fixed places

FIFO TPMs only at `0xfed40000`; CRB TPMs with start method 7 only with their control area and buffers in the register page at `0xfed40000`; CRB TPMs started through ACPI (start methods 2 and 8, as AMD's firmware TPMs are) are started by their start register alone, without running the ACPI `_DSM`, and are not yet confirmed on a real machine; other start methods (such as 15, Arm's SMC) run as a machine without a TPM.

- Class: Minor
- Why: A firmware whose `_DSM` does more than wait for the start register leaves `users` unavailable, which refuses work and opens nothing; a machine whose TPM is not driven loses its sealed factor, but nothing opens with fewer factors than the password
- Stage: 2 (item 11), before that item refuses machines without a TPM; start method 15 with the Arm port (item 26)
