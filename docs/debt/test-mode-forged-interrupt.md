# Test mode, forged interrupt

Test mode's forged interrupt (`adkos_user::driver::prove_blocked_interrupt`) is seen to be blocked on no machine yet: QEMU's Intel IOMMU blocks it but logs it under source `ffff`, so there the proof says `untested:`, and its boot scenario checks only that; a blocked interrupt of the controller's own, logged in the moment of the forged one, would read as its block; `xhci` does not reset the control endpoint of the stick if its controller stops it over the blocked write, so there only the first of the three tries counts; only `xhci` forges one, and only on x86-64.

- Class: Minor
- Why: A mistake in how the block is read would show as `untested:` on every machine; the remapping itself does not depend on it
- Stage: The first report of a machine with a stick that says `attack:`; the other architectures with their own interrupt controllers
