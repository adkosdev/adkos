# AVX2 in Argon2id

Argon2id (`argon2` 0.6.0) marks its AVX2 function `#[target_feature]`, which a future compiler will refuse on targets without an operating system (a warning today).

- Class: Minor
- Why: The pinned toolchain builds it, and the warning is seen at each toolchain change
- Stage: 2 (item 11): the toolchain change checked against `argon2`
