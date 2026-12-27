# Signed boot chain tested only in QEMU

The signed boot chain (Secure Boot enrolment, the seal to PCRs 4, 7 and 13 and the TPM release index) is tested only in QEMU with OVMF and swtpm, never on a physical machine's firmware and TPM: a test there needs a disk adkos may erase, and adkos cannot yet install to a USB disk.

- Class: Minor
- Why: A firmware that stores the keys, measures the boot or answers the TPM differently from OVMF and swtpm could refuse enrolment, leave Secure Boot off or ask for the recovery code on every boot; each of these refuses work, asks for a stronger secret or warns on the console (`secure boot ...`), and none opens the disk with fewer factors
- Stage: 4 (item 20: installed to a USB disk once USB mass storage is mounted as a volume), or earlier on a machine with a disk adkos may erase
