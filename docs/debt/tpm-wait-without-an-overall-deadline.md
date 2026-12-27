# TPM wait without an overall deadline

TPM wait without an overall deadline: the FIFO transfer in `users` waits with a deadline for a burst count above zero, then reads the count again and uses that value; a device on the TPM bus that answers a count above zero and then zero makes no progress, and the transfer has no deadline of its own.

- Class: Minor
- Why: It needs a device on the TPM bus (the machine in hand), the same position as the TPM bus row, and gains only a hang of `users` where a TPM that never answers already leaves it unavailable
- Stage: 2 (with the TPM bus row: the transfer gets one deadline and uses the count it waited for)
