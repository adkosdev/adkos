# Manufacturers' EK certificate CAs

The CAs `adkos_tpm::manufacturers` holds, one DER certificate per file,
taken unchanged from each manufacturer's official source:

- Infineon: the OPTIGA TPM certificates page (pki.infineon.com).
- STMicroelectronics: technical note TN1330 (secure.globalsign.com and
  sw-center.st.com).
- Nuvoton: "Nuvoton TPM EK Certificate Chain", revision 2.2 (nuvoton.com);
  the SHA-1 it publishes matches each file, except for
  `NPCTxxx ECC384 LeafCA 022111`, whose published SHA-1 repeats that of
  012111.
- Intel: the On Die CA root (tsci.intel.com), for TPMs inside 11th
  generation and later processors.

`anchors/` holds the roots, the only CAs trusted as they are. Two of
ST's are signed by GlobalSign's TPM roots, which sign for other makers
too, so these stay in `issuers/`, for the tests only, and are not built
into the image. `intermediates/` holds every other CA a chain may need,
since a TPM keeps only its EK certificate and nothing is fetched at boot.
Most ECC roots are on P-384 or P-521, which only code not proved yet
checks. The tests check every signature here; `strict` takes those of the
P-384 roots on their P-256 CAs as they are, and checks every other date,
name, limit and signature of such a chain with proved code. Roots that
sign only TPM 1.2 EK certificates (Nuvoton 1012, 1013, 1014, 2010, 2011
and 2012) are left out.

To add or drop a CA, add or remove its file, its line in
`src/manufacturers/list.rs` and its line below; the tests
check that every file is listed in both, here with its SHA-256.

`scenarios/ek-ca.bin` is not a manufacturer's: it is the test CA of the
boot scenarios, whose key `xtask/src/ek.rs` publishes. Only a build with
the `test-manufacturer` feature trusts it, and images that ship are built
without it.

| File | SHA-256 |
|------|---------|
| `anchors/infineon-optiga-ecc-root-ca-2.bin` | `ee0c827555c4e9012037df4257bb8aaa26084a17b13ede41cd7895c8d6c11190` |
| `anchors/infineon-optiga-ecc-root-ca-3.bin` | `5a84cc3476221cce5be81af8d755d175fea03d208b3412a231710c56774542fd` |
| `anchors/infineon-optiga-ecc-root-ca.bin` | `cfeb02fecd55ad7a73c6e1d11985d4c47dee248ab63dcb66091a2489660443c3` |
| `anchors/infineon-optiga-rsa-root-ca-2.bin` | `b413c71580af3ec5efe83fad31db2d4af4612355e3b01e50903b10763d738894` |
| `anchors/infineon-optiga-rsa-root-ca-3.bin` | `976b0579c016741b0003bf8055e920ab08f72abc819547b3480b0c141e956b70` |
| `anchors/infineon-optiga-rsa-root-ca.bin` | `899e35474c9807eb4c7f2f7a12da0028fb250cd02154d0009fca7d9c66574f3b` |
| `anchors/intel-ondie-root-ca.bin` | `beb40bb7507b33967226aa80e084749fbb6593893c642e818d682e9a8d07fc24` |
| `anchors/nuvoton-npct-ecc521-root-ca.bin` | `083e7bd13e8fe0bb9b0c64db9e0c8356681df65714d2d5c4925eb98ae1369d40` |
| `anchors/nuvoton-tpm-root-ca-1110.bin` | `2782e51a95e86d9557fe4204316cf805bd6f5898f81f9732e944d742bcdc5f54` |
| `anchors/nuvoton-tpm-root-ca-1111.bin` | `e38c280f7c0e0b49f31efc7531032bb6a86c3fba4eb89beb1d510eaa4510ae4a` |
| `anchors/nuvoton-tpm-root-ca-1210.bin` | `ba70a6ea7b77c7fee8947a07b1e70e0b26d39ce5e6307f63d5e4b9507f19a157` |
| `anchors/nuvoton-tpm-root-ca-2110.bin` | `4aebe77a51ed29959a7f9f5e07a24a558dee8167f3985d724995a541c258dfda` |
| `anchors/nuvoton-tpm-root-ca-2111.bin` | `cd8185ff8995ed09811970090a8c36fafab34ef87f47fa51fdb9ecf95c9c2e04` |
| `anchors/nuvoton-tpm-root-ca-2112.bin` | `66e3a1013d4f697700f731e7d68c69b58351f90ec9580d85862d020ab4abf1af` |
| `anchors/nuvoton-tpm-root-ca-2210.bin` | `fc61abbc18100f460205ebe09d8c3e6995ac2be2234344a7facb62e15f9a7584` |
| `anchors/nuvoton-tpm-root-ca-2211.bin` | `2bbc5db224b8f28a6d2cf336d4da7ab21c8c490e3d60ef497801dc0b6ac00227` |
| `anchors/st-stsafe-ecc-root-02.bin` | `fd1e7b68accd825636b27b3177c67402d463a7f04c97b6c47ab705fcdc1a04f6` |
| `anchors/st-stsafe-rsa-root-02.bin` | `c8f179943356e13d9d84b100201cefabbf408880241e5329e60d950ce1dea623` |
| `anchors/st-tpm-ecc-root-01.bin` | `c541d7e5b9e3f935621acbd403896225ec641036c9ae3b5f7ac793a606ff9b79` |
| `anchors/st-tpm-root.bin` | `f8e37a86b689a20a6cc0c40cc3f81fb130fa9f44ce7ffa60d62590aaf87273a9` |
| `intermediates/infineon-optiga-ecc-mfr-ca-003.bin` | `64e7b27b3e4de9bc9b6ebfb23bf4f29aa71380de337229025a11ced4ae4d798b` |
| `intermediates/infineon-optiga-ecc-mfr-ca-007.bin` | `82b5355eed457a3b3a9a2057cc587834d06db33ca04fa9f36c6203af58ed0087` |
| `intermediates/infineon-optiga-ecc-mfr-ca-009.bin` | `18fb3a6b88cacf32eb70cc072de3c45150ebb8ff6deac646bac926081865aa1f` |
| `intermediates/infineon-optiga-ecc-mfr-ca-010.bin` | `aa6a2b54bfbf090b6a2a7abbe494a2b6b47520e1c2ed7807ba54efc99cbdb5c9` |
| `intermediates/infineon-optiga-ecc-mfr-ca-011.bin` | `b559a84e6332a7b4e32b4d3739e372e3c517ba5a4ccffee1daaf80bc641628ee` |
| `intermediates/infineon-optiga-ecc-mfr-ca-016.bin` | `93deddc3f9163cc5b5d96efdbb02c345cea4cb162063fbdb477f17bc18f6a0d7` |
| `intermediates/infineon-optiga-ecc-mfr-ca-017.bin` | `37152e2ff0b47fc344cba69c87e5ee49482c97df302978d65609045ac1171580` |
| `intermediates/infineon-optiga-ecc-mfr-ca-018.bin` | `fca2419f7db6d18b49d839131921b38f71e9034bb53b5583d08b3a6a4d4cab2a` |
| `intermediates/infineon-optiga-ecc-mfr-ca-019.bin` | `783a277bc48e787c74fe8bd39e5c266ebb583468785f79fd89173193390bfa21` |
| `intermediates/infineon-optiga-ecc-mfr-ca-020.bin` | `c0069f27413dc90854ef8fc3cda6066273572a9a2ba980dbf7021121fecd9beb` |
| `intermediates/infineon-optiga-ecc-mfr-ca-021.bin` | `4ae6bdecb6048cb63f787b04ca4d07a0ad972e5b4e31524bf1ad92ed467ab6f7` |
| `intermediates/infineon-optiga-ecc-mfr-ca-022.bin` | `e16bddf5b812138bee2c29643445a7f6e03ca11b6b25b1a23f9b6edf5563d1e4` |
| `intermediates/infineon-optiga-ecc-mfr-ca-029.bin` | `766507db64abf98e14d1c3c754d09d480b981c0f782a2f397e58811808b9d759` |
| `intermediates/infineon-optiga-ecc-mfr-ca-034.bin` | `9dc686a5e4afa415001c209c1aedd27622a53b09574e63d42296fdd617e5da97` |
| `intermediates/infineon-optiga-ecc-mfr-ca-035.bin` | `1f61aed7c9d57bae64f2ec756c6b7dbdeaa1e33b6754e1911ea42c59cdec14d4` |
| `intermediates/infineon-optiga-ecc-mfr-ca-036.bin` | `6d2e7e19a2fba84bf85266cc23276b78e33fdf505cba6d7790c52cf74f011f4a` |
| `intermediates/infineon-optiga-ecc-mfr-ca-039.bin` | `a0d7fb8fe2a734357bda977aac363171a2422d30d07090b1f1077918042d8b78` |
| `intermediates/infineon-optiga-ecc-mfr-ca-040.bin` | `ce0f7129f5dafa559814687923a95c09de795b9acea35f446d5271bcc1efabf5` |
| `intermediates/infineon-optiga-ecc-mfr-ca-041.bin` | `6071951bed6f38f991a941788d2990ce4dd7a1eda55a5a8b4671518006597aa0` |
| `intermediates/infineon-optiga-ecc-mfr-ca-042.bin` | `d137d82c85cfc0285f707a8da2966d543e8133c54495c5a6cfc34ed2b94fcf44` |
| `intermediates/infineon-optiga-ecc-mfr-ca-052.bin` | `e34d823f3ebe4e22af65db89cc3689215e5b690f3a2ecd4936ae426cf5f1e856` |
| `intermediates/infineon-optiga-ecc-mfr-ca-054.bin` | `e3bc479138cf7285ee0da6ee38579210049707d7f4c6829a17eb84704d788420` |
| `intermediates/infineon-optiga-ecc-mfr-ca-055.bin` | `d751fcbd0b8c8b799f2e6d95a0d6ff2e5d4084a04d5541c4fc91559d19fc95fd` |
| `intermediates/infineon-optiga-ecc-mfr-ca-056.bin` | `600f0f05414e4cd0e7427fa820cc9229bcf15e20767645d76be349b6a15a4c35` |
| `intermediates/infineon-optiga-ecc-mfr-ca-059.bin` | `2cf44f32fa67c460493e11dce1af849d57e4f919ff5583fd71c56d8cca3a2f0c` |
| `intermediates/infineon-optiga-ecc-mfr-ca-061.bin` | `2a87abc0e2a2f2871b734077e5ea15f4fa0b357eee29f8fa835c8457877f092f` |
| `intermediates/infineon-optiga-ecc-mfr-ca-062.bin` | `ecb83698a1168441bc6772154bc46aa6f7e157fec14700c00418376a0a7bd992` |
| `intermediates/infineon-optiga-ecc-mfr-ca-064.bin` | `f3b7006e2f8d11c4baa57d4e68476169d0c1ee8ca9b9f4a2b3ef0130e5d72515` |
| `intermediates/infineon-optiga-ecc-mfr-ca-065.bin` | `8313d066a95e14e63c5ac712edf453068d1c2f5bef6da33a5d72578c8eb24aa1` |
| `intermediates/infineon-optiga-ecc-mfr-ca-066.bin` | `f4d2ad7c44492444ba5623ad9c48e6f3ff68c938c505ab7166587734b49d7bab` |
| `intermediates/infineon-optiga-ecc-mfr-ca-069.bin` | `08f02c0cf5e8ae833001517cdaee51816b8eda3d198d6c05ab93c863a5b79483` |
| `intermediates/infineon-optiga-ecc-mfr-ca-070.bin` | `936e535cd6a027e14b9d536c0b4f968430bae34396e16d1fe31c85a632647900` |
| `intermediates/infineon-optiga-ecc-mfr-ca-071.bin` | `4af52c81fd383f676f7e207f8d4446c1c0b9ca58e3d76f97806d635958e3b441` |
| `intermediates/infineon-optiga-ecc-mfr-ca-074.bin` | `6ee2453cbae681043e3b12d01b495c06aec4ed379842ade146b4477f486c5254` |
| `intermediates/infineon-optiga-ecc-mfr-ca-075.bin` | `73aa50c81ea4395eac55c0b69d58c5ec5aaf32faa259172f537ccd9d504e7780` |
| `intermediates/infineon-optiga-ecc-mfr-ca-077.bin` | `f53b8b0e97c66198f481674845d37780a6fdbb0233ee611ed57fbbff663acea5` |
| `intermediates/infineon-optiga-ecc-mfr-ca-078.bin` | `3487ebbb5e396cfe76b16db08df3e473b66ab46d63ab996a1d62ce97f93f8c8c` |
| `intermediates/infineon-optiga-ecc-mfr-ca-079.bin` | `f16f4aa303aa3fd16ed8c801f963494284e9e2b76c35f2910855f9f3eb540c08` |
| `intermediates/infineon-optiga-ecc-mfr-ca-080.bin` | `b86f35ed594350cd24b137f0b36e36e71c6cedcf8b969533330dbfdd38fcb4b4` |
| `intermediates/infineon-optiga-ecc-mfr-ca-081.bin` | `4a80e31f8339f342c47d6e41e342f1e685d3e701b47bf322897c699dce27db1d` |
| `intermediates/infineon-optiga-ecc-mfr-ca-084.bin` | `7a09cc8fcd2244974135b704d8a292862119133fd433cc2b924a0e88a5389433` |
| `intermediates/infineon-optiga-ecc-mfr-ca-085.bin` | `e69724c0d69de75ddc21cf5dbe5fdeef962949c232a723636fce1be14541edbf` |
| `intermediates/infineon-optiga-ecc-mfr-ca-086.bin` | `b45c315daf4b886a418c6d8643fddffddf8b3fabddaa183c5fc5341338529901` |
| `intermediates/infineon-optiga-ecc-mfr-ca-087.bin` | `7fcb7e5abc392a3cf2355e185f0817368dae8f771a4727abea3cc5b0371f5784` |
| `intermediates/infineon-optiga-rsa-mfr-ca-003.bin` | `5bd8f015e92dd368384efd0352cf5b3bb8a0f42db3a017392dee45926b9d0750` |
| `intermediates/infineon-optiga-rsa-mfr-ca-007.bin` | `cfc15fe7d8cd7ae960db3fc148a97f396f791447404c53931fe97a38a50b7576` |
| `intermediates/infineon-optiga-rsa-mfr-ca-009.bin` | `9aac4a6ddc6ba1fe1a99322f8b6ae72f83ab9f17c7caf664d03d02619788e300` |
| `intermediates/infineon-optiga-rsa-mfr-ca-010.bin` | `0fef986eb5e34a2df81420707c2452abdfe386a3038f23d7568fbcc3cf54bac6` |
| `intermediates/infineon-optiga-rsa-mfr-ca-011.bin` | `a83379f92a341beb61b67f03506644940feb4b85ea504a9d2213bca52c889f89` |
| `intermediates/infineon-optiga-rsa-mfr-ca-016.bin` | `658ac01a984672bc9573cd7cf0a8a1a49b61b46ca98603ef424a88ae758cee37` |
| `intermediates/infineon-optiga-rsa-mfr-ca-017.bin` | `6935eaa62262613b08906e8cd3586bdbcd3b6b084e09f3e92b3d636a9616c8bf` |
| `intermediates/infineon-optiga-rsa-mfr-ca-018.bin` | `622c3dee97942ba7fdaa7392de6c591965bd3285f6e40a4584ca7ca308576652` |
| `intermediates/infineon-optiga-rsa-mfr-ca-019.bin` | `584d50711f86655c004be98e79e9472cfff2141c22c0e37604dc8b1f0ba2d9c8` |
| `intermediates/infineon-optiga-rsa-mfr-ca-020.bin` | `c2329f6fc23b8e189360a587c35a6ffacef97614f16aba83676155762aaf0665` |
| `intermediates/infineon-optiga-rsa-mfr-ca-021.bin` | `be3d60cdcb594b28097cb643f5e7ccacb4af36ffa0c1863fa292389681aad067` |
| `intermediates/infineon-optiga-rsa-mfr-ca-022.bin` | `d3c4ec52ed9289842c4f4e1e31fb23c4b03cc91163f9f3748b8a706d81113bed` |
| `intermediates/infineon-optiga-rsa-mfr-ca-029.bin` | `fc7160eaa18a03722b534aeaa4167fee44555a9f1d8e4d725d1b69cafd280946` |
| `intermediates/infineon-optiga-rsa-mfr-ca-034.bin` | `aa425299e6fae242cc7d5abf3d3b9bb456d8df985366bfdc920352bf261def05` |
| `intermediates/infineon-optiga-rsa-mfr-ca-035.bin` | `9efd7b3c07f9f71757facec5472b9e8a808ba15e6dda7ae945aaf3ce5e79be52` |
| `intermediates/infineon-optiga-rsa-mfr-ca-036.bin` | `cacee4bb37b35ea86060818aac5037d26ebf41af42e9b8448da2565ad3396bb9` |
| `intermediates/infineon-optiga-rsa-mfr-ca-039.bin` | `94c2f74fbac0536cd78f6403508e4f1cd12a125d6be573000c45bc9ac4db3e6b` |
| `intermediates/infineon-optiga-rsa-mfr-ca-040.bin` | `1fbe9d46e9dc098e54bcbbfb79f0c8b0022768566630dd91717d044325b71352` |
| `intermediates/infineon-optiga-rsa-mfr-ca-041.bin` | `ecf9c2a461b15618fab57b50be876a04e64b1b46f07f7752638560ff1c9a9229` |
| `intermediates/infineon-optiga-rsa-mfr-ca-042.bin` | `753dc25c0edc22915e988db5c4810a3867793a009eb7e49b81d0443f6bca4a75` |
| `intermediates/infineon-optiga-rsa-mfr-ca-052.bin` | `0a09f21218965091f7db189ad174eb2472dce50aad99d142f5a2c2da68f2d6c6` |
| `intermediates/infineon-optiga-rsa-mfr-ca-054.bin` | `70c83e5b3a4c92fa9bb4aa49d501fe969a466d935b2ec41a7b4de5ac7c013913` |
| `intermediates/infineon-optiga-rsa-mfr-ca-055.bin` | `f5334ebd117df16116ed8a0cbf96c9be9fa0a3d95e2fc7f929701b4ee7475048` |
| `intermediates/infineon-optiga-rsa-mfr-ca-056.bin` | `f7fe3ceff0dde3709b1cc6d76bea1d48bdcace5bd66061a94751fe69329b174e` |
| `intermediates/infineon-optiga-rsa-mfr-ca-059.bin` | `492b2158958cdededf3b658f64d9af978d9272e48ab47d16b79a0112e37488e0` |
| `intermediates/infineon-optiga-rsa-mfr-ca-061.bin` | `6fa464e78493ecccb2b0c3284f5fc628403be2b37c6b6af7923c151041d48b26` |
| `intermediates/infineon-optiga-rsa-mfr-ca-062.bin` | `919d3d0d2f07f749c6755b0488dd46599741532c8a71f05fe6c603b0d5cacd54` |
| `intermediates/infineon-optiga-rsa-mfr-ca-064.bin` | `0ac8ba7a0cfc281e373d7ad728dce530a68437677805adb431a06516429c8162` |
| `intermediates/infineon-optiga-rsa-mfr-ca-065.bin` | `aa68b599330f05537eaa29ec754edc51e37d860ab3bef88bd6993ec25a3ec22e` |
| `intermediates/infineon-optiga-rsa-mfr-ca-066.bin` | `f7f8781b517beba6f234e1a5275346dde5389af0fce11a9a80043a5845218a9b` |
| `intermediates/infineon-optiga-rsa-mfr-ca-069.bin` | `276117bab51b1368b07b6c2b42a7f7c5aa182dcfc975c4066fa6d441e8f8ed27` |
| `intermediates/infineon-optiga-rsa-mfr-ca-070.bin` | `51b8a0de45e6126fe2beeeb0e011ccc93f6714cbb3d4620af07c172af710dc89` |
| `intermediates/infineon-optiga-rsa-mfr-ca-071.bin` | `1252a8f3c180274669c3cc0b14e8fadf2e02c2e137d73234cd72fac88dcbe226` |
| `intermediates/infineon-optiga-rsa-mfr-ca-074.bin` | `15dae01ca632da40fe8aba3b80d01ac9d9da72b566720c566114c135863fe364` |
| `intermediates/infineon-optiga-rsa-mfr-ca-075.bin` | `650d16543ee052b56cc0f6727883740c55d26f225a57c50fd5ad8f64f07255da` |
| `intermediates/infineon-optiga-rsa-mfr-ca-077.bin` | `c9375aa439e08c79b1140ff60730dfcda8695e914d8aa06476a35fb867875834` |
| `intermediates/infineon-optiga-rsa-mfr-ca-078.bin` | `7fb7a06d4a5b7b439613a468c1de4606cf0addb3886ec068e354d1cbc2aee1bb` |
| `intermediates/infineon-optiga-rsa-mfr-ca-079.bin` | `632a0d85b225d33677f72e813092bdf629da48b43ee7883cf2e9af108532f144` |
| `intermediates/infineon-optiga-rsa-mfr-ca-080.bin` | `d6961a8b1c892201e6b1b7a05f061761e6697d4011270413c0bb781def210f6c` |
| `intermediates/infineon-optiga-rsa-mfr-ca-081.bin` | `d184842b9706a49252772309e10518edab2feab7b10d82ee445a5e585ac359be` |
| `intermediates/infineon-optiga-rsa-mfr-ca-084.bin` | `b67c8633b803e9feb6ed0f0b35febbcbe5f5739cbc7080c0c32e87c807555c24` |
| `intermediates/infineon-optiga-rsa-mfr-ca-085.bin` | `cf25d3b11567a76259aed3fa8ca90d1c92c822e8f408a60850c1748fbbda05b5` |
| `intermediates/infineon-optiga-rsa-mfr-ca-086.bin` | `258c2663bd8c49154e666a6582bd05712233b36732ee18dfe6a42bb762f22304` |
| `intermediates/infineon-optiga-rsa-mfr-ca-087.bin` | `f43aa9cc82b5baf4e60bf8b6a63341f1bdc9988a9bef00819e3f027e5584c83a` |
| `intermediates/nuvoton-npct-ecc384-leaf-ca-012110.bin` | `bf4cd3d1224b5d3f954991992ef30f91a34f7a880fabae75ad10184594ddf42b` |
| `intermediates/nuvoton-npct-ecc384-leaf-ca-012111.bin` | `30dd089c936d158c4515fb5cf00e0ee3f8f5ea4bc7d4844d4dec6ef23d040fc8` |
| `intermediates/nuvoton-npct-ecc384-leaf-ca-022110.bin` | `99517a0395f95ea8422abe75997f4be1107c0249749407f4fe1de3c1e5a43dcc` |
| `intermediates/nuvoton-npct-ecc384-leaf-ca-022111.bin` | `aa9a1682088775b6c2558c89a891591713ee0f23adada04e17d001a7fbbd55d0` |
| `intermediates/st-tpm-ecc-intermediate-ca-01.bin` | `015bcfc3943540d18691bf95c939b0e560b293a835b1c32ff1dced975376ac42` |
| `intermediates/st-tpm-ecc-intermediate-ca-02.bin` | `695ad0f0236f047c2ccc9abacaf4d07a3e91251912cf4ac65aa49c8fff352bc5` |
| `intermediates/st-tpm-ecc-intermediate-ca-03.bin` | `a4b4895991223ea2b957152e0ff0b126e8ba8ee1a563d93bc600dc86dff41095` |
| `intermediates/st-tpm-ecc384-intermediate-ca-01.bin` | `4a13dd436b11d705ecfbea7d7027b7a45dee1afcb53a0ed8640e13578c64bc69` |
| `intermediates/st-tpm-ecc384-intermediate-ca-02.bin` | `97a13b81a111ad41658664263bc1ca450a9245cb0bfb15717f230eacad02c0bd` |
| `intermediates/st-tpm-ecc384-intermediate-ca-03.bin` | `3141ea3b55a11f632e61df027cee4b4c8a9febe312615f8898d20844a182f1ae` |
| `intermediates/st-tpm-ek-intermediate-ca-01.bin` | `6c3ba9f3ce8f095179e42b015fa1e81cf6e260e140fc5ffcb0dd418da5acafd7` |
| `intermediates/st-tpm-ek-intermediate-ca-02.bin` | `dc62a3b996414573df20bcaf013f0aae47b102e599f63b23c9bf0b6448a60b53` |
| `intermediates/st-tpm-ek-intermediate-ca-03.bin` | `6b26c20162a9de2d0f69dbc8c04b95c127f5ca5b153d7a01a7a6cf9ab88ad834` |
| `intermediates/st-tpm-ek-intermediate-ca-04.bin` | `25e87e5f9d8215e78b1a916d5d529b5ad9b3bfb52dbbf2d8c3ab211f6124caca` |
| `intermediates/st-tpm-ek-intermediate-ca-05.bin` | `870fc181411d24c81e84ec45cd9bcc87b41253342ed688eee6d9139b31b44002` |
| `intermediates/st-tpm-ek-intermediate-ca-06.bin` | `9343d2d7f3c8708526e6f224563bebda23f534c518f2a1a421ebcce01557247c` |
| `intermediates/st-tpm-ek-intermediate-ca-07.bin` | `19bbcef93fc0877ae66eba97ade4e15c3d77054f39cd1183486f12b8fa5c42b2` |
| `intermediates/stsafe-tpm-ecc-intermediate-ca-10.bin` | `af644ce30a372fc59d0185bcc515779fea77e7d662281b39b36c32bb36b2f3a9` |
| `intermediates/stsafe-tpm-ecc-intermediate-ca-11.bin` | `7954a80c48f59d1bbcbc5de39da42de963bf9d6fce2e7b0614fec0abed7d0c61` |
| `intermediates/stsafe-tpm-ecc-intermediate-ca-20.bin` | `ad032d3a142c4aaf35b39ade2d311e943986f4f522ebcd65cd94c5edc1416836` |
| `intermediates/stsafe-tpm-ecc-intermediate-ca-21.bin` | `6a4a8e2a9c2e58540d4dd2e51ad557ec4dab706173368f3546082568e0532c5b` |
| `intermediates/stsafe-tpm-rsa-intermediate-ca-10.bin` | `60f5d4cb0974202e78a9d3d2a6e0b13d1390d944a23db5aaf867ff8f8a710b74` |
| `intermediates/stsafe-tpm-rsa-intermediate-ca-11.bin` | `77a174e9e1c47cb788e31ac8f39a65d07c0cd35f850da8addf427c14810af88b` |
| `intermediates/stsafe-tpm-rsa-intermediate-ca-20.bin` | `01169235efd77842b40bd9030175e46894da6c0a2cd838125ee426a8c41a5374` |
| `intermediates/stsafe-tpm-rsa-intermediate-ca-21.bin` | `251f0c6199a14190f978dfd39a94fcd23674f99efb880ba2a1654d49af2b06a7` |
| `issuers/st-globalsign-tpm-ecc-root.bin` | `5a8c7b5eb888cfce9322068e80e82b28b554ffeb7fdc9638dcb3763077401d26` |
| `issuers/st-globalsign-tpm-root.bin` | `f27bf02c6e00c73d915eeb6a6a2f5fbf0c31ae0393149e6b5c31e41b113841c3` |
