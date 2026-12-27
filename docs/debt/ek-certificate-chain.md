# EK certificate chain

EK certificate chain (`adkos_tpm::genuine`): no revocation is checked, so a CA that has expired or been retired still vouches for every EK certificate dated within its old validity; the RSA check calls HACL\* bignum functions that `libcrux-hacl-rs` exports but marks as meant for its own use; the issue date is found by asking `rustls-webpki` to check the EK certificate alone, which relies on it reading that certificate's dates before anything else.

- Class: Minor
- Why: A manufacturer's CA key that leaks can sign EK certificates dated in the past until the CA store drops that CA; a change in either crate's internals shows in the tests and the `ek_chain` fuzz target, and in the date lookup it can only make the check refuse a real TPM, as every signature is still checked
- Stage: 2 (item 10): the store of manufacturers' CAs drops revoked ones with each signed update, and the internal calls are reviewed on every update of the two crates
