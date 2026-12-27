# Limit mutants

Limit mutants: a test that runs out of the 4 GiB heap cap fails like any other, so a doubled limit whose only effect is that a test asks for more memory than the cap counts as detected (today `libs/fs/src/v7/groups.rs::MAX_BLOCKS`, whose test also checks the refusal).

- Class: Minor
- Why: A limit whose tests only allocate up to it, without checking what happens past it, could pass as tested
- Stage: When a row's tests are next touched: bound what they allocate, then tell a test stopped at the cap apart from one that failed
