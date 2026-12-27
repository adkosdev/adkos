# DMA before authentication in no-iommu mode

In `no-iommu` mode the kernel gives devices DMA on a machine without an IOMMU before `users` can authenticate the volume's mode record, which needs the disk key.

- Class: Minor
- Why: Someone with the machine in hand who hides its IOMMU in the firmware setup, flips a `strict` disk's attribute to `no-iommu` and adds a hostile device gets the password refused, but the device can read memory during that boot if the owner then types the recovery code despite the `not secure` warning; it is minor because it needs the owner to type the recovery code into a machine that warns it is not secure, as typing a password into a tampered machine would
- Stage: 2: `users` refuses the recovery code on a `no-iommu` boot unless the setup confirmed that mode, or the loader reads the mode from a record it authenticates
