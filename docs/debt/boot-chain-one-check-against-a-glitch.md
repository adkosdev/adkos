# Boot chain, one check against a glitch

Boot chain: the loader verifies each signature once; against a glitch only the answer of its checks is hardened (a value built by two branches, compared twice, and a tally of the checks), not the verification itself nor the boolean it gives.

- Class: Minor
- Why: Someone with the machine in hand and fault-injection gear who flips a result inside ML-DSA, Ed25519 or SLH-DSA verification could boot an unsigned image; the kernel and initrd are not measured, so the seal still opens to it, and it could capture the password the owner next types; it takes a lab attack on the machine in hand
- Stage: Kept by design while the loader's verify time allows one run; verifying twice costs about 2 ms more on the build host, measured against the loader's time budget once the loader is timed on the reference machines
