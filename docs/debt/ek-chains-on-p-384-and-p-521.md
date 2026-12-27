# EK chains on P-384 and P-521

EK chains on P-384 and P-521 (`adkos_crypto::unproven`): their signatures are checked by RustCrypto's `p384` and `p521`, which are neither proved nor audited, and they add 27 crates exempted in `cargo vet` to `users` and `selftest`, the only images that hold them.

- Class: Minor
- Why: Only `no-iommu`, which already says it cannot prove everything, accepts such a chain, and reports it as unproven; a flaw in these crates could let a forged EK certificate pass there, and costs nothing in `strict`, which refuses the chain
- Stage: When proved or audited code checks ECDSA on P-384 and P-521 (libcrux or HACL\*), the check moves to it and `strict` takes these chains
