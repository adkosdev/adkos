# TPM proof not run on a real TPM

The proof that the TPM made its storage primary (`TPM2_Import`, `TPM2_Load` and `TPM2_CertifyCreation` before the first seal, [the TPM bus](../tpm.md#the-tpm-bus)) has run only against swtpm. Test mode does not run it: it sends the TPM only commands that change nothing in it, so its report cannot say whether a machine's TPM takes the exchange.

- Class: Minor
- Why: A TPM that lacks one of these commands or answers it in another way is refused before anything is sealed (`users unavailable reason=tpm not genuine`), so such a machine cannot be set up; a false primary is never taken because of it
- Stage: 2 (item 10): the first setup on each reference machine shows it (the Intel one in `unproven-tpm`, as `strict` refuses its TPM before the proof), and test mode has yet to ask whether the TPM lists the three commands, which `TPM2_GetCapability` answers without changing anything
