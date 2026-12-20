# Sources

Fetched on 20 December 2026, pinned to these commits. SHA-256 of each file follows.

- `third_party/libcrux-ml-dsa/`: Cryspen libcrux, https://github.com/cryspen/libcrux, commit ba253df469d8, `libcrux-ml-dsa/` version 0.0.13: `src/` without the AVX2 and NEON code, `Cargo.toml`, `README.md`, and `proofs/fstar/spec/Spec.MLDSA.*.fst`; with libcrux's `LICENSE`. Apache License 2.0. Its hax/F* proofs cover the arithmetic, NTT, encoding and polynomial modules; signing, verification and sampling are not verified upstream. `tools/antt_kats_204.py` also reads the known answers of its unit tests (in `src/ntt.rs`, `src/sample.rs`, `src/encoding/*.rs`, `src/simd/tests.rs` and `src/simd/portable/arithmetic.rs`).
- `testdata/acvp/`: NIST ACVP-Server, https://github.com/usnistgov/ACVP-Server, commit c719d09ba78c, `gen-val/json-files/` ML-DSA-keyGen-FIPS204, ML-DSA-sigGen-FIPS204 and ML-DSA-sigVer-FIPS204. From the National Institute of Standards and Technology; its notice is in `third_party/acvp/NOTICE.txt`.
- `testdata/wycheproof/`: C2SP Wycheproof, https://github.com/C2SP/wycheproof, commit cb2308fa39a7, `testvectors_v1/mldsa_{65,87}_{verify,sign_seed,sign_noseed}_test.json`, and its `LICENSE`. Apache License 2.0.
- FIPS 204, *Module-Lattice-Based Digital Signature Standard* (August 2024), https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf, fetched on 20 December 2026 and not kept in the repository: `fips204/specs/Fips204.antt` is written from it, and `docs/SPEC-REVIEW.md` reviews it against it. Its Appendix B's zetas are quoted in `tools/antt_kats_204.py`. SHA-256 `57239b9f84c03227eda3ca0991204dc7764c79af9ce2e6824eda774918d46b6b` (`NIST.FIPS.204.pdf`).
- `testdata/cctv/PROVENANCE.md`: our note on C2SP CCTV's accumulated ML-DSA tests (commit b88c4b206254), with the hashes CCTV publishes. CC0 1.0.

```
7f3ad29265db289ef99d743c64817f481ddfee047f688e5efee89f860ef18612  third_party/libcrux-ml-dsa/Cargo.toml
c517c468fc7f8d83319dd8b3743923f6891e0dfbaf7c57a874758c8f39b98564  third_party/libcrux-ml-dsa/LICENSE
d236a227edd038fc3dec6cff9f45b95f179e6d3adb4bc00c4436e36ebf15f131  third_party/libcrux-ml-dsa/README.md
9fbcae5afde101dc48d940a7da14db9c7da9f9984141377acd347d95495f8842  third_party/libcrux-ml-dsa/proofs/fstar/spec/Spec.MLDSA.Math.fst
fac2683486709760cfaa84f220120edeb24460271f440c0ae7aab68e78654797  third_party/libcrux-ml-dsa/proofs/fstar/spec/Spec.MLDSA.Ntt.fst
93636fb79020f3741f7ec01f9284c667223f137c6bc8b1ea9b6e6fc66bde99c2  third_party/libcrux-ml-dsa/src/IMPLEMENTATION-NOTES.md
1d91b4389c5e84539b4bae15300fba4513fda9b5c2f98ee497c99a7088ae13d7  third_party/libcrux-ml-dsa/src/arithmetic.rs
cff1f673cba9530777a6ec107ea14b1983415e05bdb9f273215da169f1aa3de2  third_party/libcrux-ml-dsa/src/constants.rs
5ba4b099bbb43d4ee65c35a98a724eb03e2eb5775a08a2bd32952c9e6babad58  third_party/libcrux-ml-dsa/src/encoding.rs
7a0ac80660f159fa006ab9729c4940e595ccf9e2765b80f8ff3cb6e83c8decc2  third_party/libcrux-ml-dsa/src/encoding/commitment.rs
6089ff31948cd373635680061bb3b2558546eec57b0daa4a7c0995719a5d148e  third_party/libcrux-ml-dsa/src/encoding/error.rs
d6e6dcb588754c60f3ea5a64c387a8c886b999a10470896197eea98f42dbf1a3  third_party/libcrux-ml-dsa/src/encoding/gamma1.rs
88aa5f8a0e3bf5f0342c9cd43a10e5c0b4ef837a6f32f9f08dac89bd634b4f34  third_party/libcrux-ml-dsa/src/encoding/signature.rs
68e554b833b8444b552f18a3d84dac68e7dc1d9a83c1eb101a8e82750e6b5116  third_party/libcrux-ml-dsa/src/encoding/signing_key.rs
0d7d8ecd16caaca9b8779950072803466378a17f8d888f4ea8a9d29a951232c7  third_party/libcrux-ml-dsa/src/encoding/t0.rs
5a20b04b53ebd9f962be7eac8fa04ee9e240c4fa3de408283ab6d3787cfb0c1b  third_party/libcrux-ml-dsa/src/encoding/t1.rs
fc723ae71a9db2955dbecb2d241f85a08c0acb3001501ae51ff10d245f509285  third_party/libcrux-ml-dsa/src/encoding/verification_key.rs
1391f3bb70c535d11d88cab0e24a29152ab7f5125815af2c413cef31217007c0  third_party/libcrux-ml-dsa/src/hash_functions.rs
6d862b2d4917cea51eb0851ddbd8ff5a5646125f487fb94e19e473feaf59ffbc  third_party/libcrux-ml-dsa/src/helper.rs
3f6801aff9991baf724792bd2bc58a11211d6c7722621dad94bb52b234fabde4  third_party/libcrux-ml-dsa/src/lib.rs
1770f3c115db8260d09063b1452c6bd02aa7cd480cad37d0db0cf1752119c4e7  third_party/libcrux-ml-dsa/src/matrix.rs
f879604a3fdd29233d8aca27c65be91f57eba18fe13a48cd7421b9631afe989e  third_party/libcrux-ml-dsa/src/ml_dsa_44.rs
8e58af45e232f8b4ed2b5932bd6ba080987de1e9ea5dcd58f10d587363220513  third_party/libcrux-ml-dsa/src/ml_dsa_65.rs
039c55408de1eed50a118ac25ff5898e21df5702b0eb24f91602b6b3b3367981  third_party/libcrux-ml-dsa/src/ml_dsa_87.rs
74f268079df8a4a357b9f5299aa643da2f667c91a497386c136d021bcdf13d3f  third_party/libcrux-ml-dsa/src/ml_dsa_generic.rs
1f6d5f653195c0340f7239ba108dcdc13bf57b1f5d3eb76de87729f4a01b40f1  third_party/libcrux-ml-dsa/src/ml_dsa_generic/instantiations.rs
1a2237ee8f4e9182134bc29332a1fdbc5c13b2d0c2878ff25ec372b935d075b4  third_party/libcrux-ml-dsa/src/ml_dsa_generic/multiplexing.rs
629e44236edbcb5de584e85c00abd1b24a08899b0873865992b25c786881d819  third_party/libcrux-ml-dsa/src/ntt.rs
1ddc6aeedb4e9987c63ef8f8e65080e64727db0d620023db1bb78a4cc83409a1  third_party/libcrux-ml-dsa/src/polynomial.rs
4e3533669fff7d65bbcc6904bf6ea9f75ba2ee8bf650ec7a118168b7a3987578  third_party/libcrux-ml-dsa/src/pre_hash.rs
33462eb0a28321aad67c97c984ed895174f28626dfec910de4e6c2b33d425d1f  third_party/libcrux-ml-dsa/src/sample.rs
9bd233c8466391d14948ed8295aeb35ea803c985d6c6d876f7612b628d01a271  third_party/libcrux-ml-dsa/src/samplex4.rs
0053a8ae400fe9bb8b2250c8ac7dfbce6b3337cf88cfd3446d9eab27d8218daf  third_party/libcrux-ml-dsa/src/simd.rs
fb3af468a54702c8ca98cb1acf30e69646a2b1ad6105e2db64ba8c9e4020b206  third_party/libcrux-ml-dsa/src/simd/portable.rs
48c80ccad0c00c8826ef99dcb07906ebfd27e6c0bb6d3853037de2026a5d082a  third_party/libcrux-ml-dsa/src/simd/portable/arithmetic.rs
1f0c8cf1bfbe84dfb8d87a890634e8ecc57664c137199aaf483fbe79484d6a62  third_party/libcrux-ml-dsa/src/simd/portable/encoding.rs
82dccffd2be018f4359e1642e65ff6d5080c29e961848ce826c2c574aa89f292  third_party/libcrux-ml-dsa/src/simd/portable/encoding/commitment.rs
2d7c53174f387c46275c974eddb7ca664d3df92109697690f4e248fdcc352357  third_party/libcrux-ml-dsa/src/simd/portable/encoding/error.rs
96ab4cd87a15b968df9787d8c1320f4a3a859ddadec5ff2b10c7dff60ab423fd  third_party/libcrux-ml-dsa/src/simd/portable/encoding/gamma1.rs
1f3cfb92aa1138031bb73efe3bc96709573d6c500b4fa562f0449007c38405fd  third_party/libcrux-ml-dsa/src/simd/portable/encoding/t0.rs
a4189e487f7e8140b123e3a1de168a679de1fa1ec8af31bb09b3d15c52ddfad8  third_party/libcrux-ml-dsa/src/simd/portable/encoding/t1.rs
a486312d09caa0447364ee5d5aa29c58510092e6fd2bcd2da7e9b49fa3e4f5e3  third_party/libcrux-ml-dsa/src/simd/portable/invntt.rs
067ee0479881ec2aeb46906abb86f698ecbf6e242bb786d4318b7fcce7ddaaa6  third_party/libcrux-ml-dsa/src/simd/portable/ntt.rs
a31526603b0cbf9dcbf7e1caf369481c39a95b919a5bbb09e33828b9f31b49a8  third_party/libcrux-ml-dsa/src/simd/portable/sample.rs
33d36e27a821add977e86bb13e0d2763a9ce4197de9c6852e846c127969bceab  third_party/libcrux-ml-dsa/src/simd/portable/vector_type.rs
51065fafedfe860317364de5dcca51ed048b4bd8a5617e813ba0ff92625222f3  third_party/libcrux-ml-dsa/src/simd/tests.rs
c84c64f4aa54d83dac1abe492900d06652a4d3b0e45a18e168ced5038ae38676  third_party/libcrux-ml-dsa/src/simd/traits.rs
ac5d91f8094ec159e292b1338b909865799616d91e32ac177553639bb72be8b6  third_party/libcrux-ml-dsa/src/simd/traits/specs.rs
f66c6a64f834026d42db2aba0acacc09d4f7708fd5fb44a3a5319a2af6bce4f0  third_party/libcrux-ml-dsa/src/specs.rs
6bf03386c4e46463f8b5b7d58cfd90d15c35655d59387b59feaf637f798ec0da  third_party/libcrux-ml-dsa/src/types.rs
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  third_party/libcrux-ml-dsa/src/utils.rs
2de20e48f07d0e3895b84197917f564504670f17c368a36eae1eed4bc20dbf85  testdata/acvp/ML-DSA-keyGen-FIPS204-expectedResults.json
d4f2771fcb883f8cb77503b6e10416b0e2d4f7c20f5cd4998fa387a3b8ac9c8c  testdata/acvp/ML-DSA-keyGen-FIPS204-internalProjection.json
e452891e6849605ece0dedaf0d4cd216cda283abd950d7503921e7b46a3f7953  testdata/acvp/ML-DSA-keyGen-FIPS204-prompt.json
17bf0355c6e30c58bf2947d01c1018c0290cb675faf1801a480ab2887e435261  testdata/acvp/ML-DSA-sigGen-FIPS204-expectedResults.json
ba88872cab864233a00a440bd8702fc6592ab28c46f556d608c82e36a6b0d3b6  testdata/acvp/ML-DSA-sigGen-FIPS204-internalProjection.json
ac916a58f4db15d30684686deaec4426b8d713932f0389ff2728e93abd7f62d6  testdata/acvp/ML-DSA-sigGen-FIPS204-prompt.json
09404115e6ae01df4d7da39d26923f5e7d0f4f4aa8337968e06151ec322e4013  testdata/acvp/ML-DSA-sigVer-FIPS204-expectedResults.json
4854f7925098fab1a5d934ad9d18c7173588257fded326749977630d5fe9173a  testdata/acvp/ML-DSA-sigVer-FIPS204-internalProjection.json
c079f98addbde09bb8a577fa37683fa592a32e82ea116f1de21c91eda8c8c9bb  testdata/acvp/ML-DSA-sigVer-FIPS204-prompt.json
58d1e17ffe5109a7ae296caafcadfdbe6a7d176f0bc4ab01e12a689b0499d8bd  testdata/wycheproof/LICENSE
a83aa58a50bad259d34e0ad626e7eacd095ee7ae80d9717c4cbe1c765edd7223  testdata/wycheproof/mldsa_65_sign_noseed_test.json
e26b2bb9ab8d45ed570ba6828c7e40b6fa3e1545bb8bc2c449c77531760133e0  testdata/wycheproof/mldsa_65_sign_seed_test.json
1ca235f61928421a173a171780beb00264ae9155dc33c52a11e1766cc7979034  testdata/wycheproof/mldsa_65_verify_test.json
911e90bfc5a40e1ebed21580c079bb5e7233e6bd87a35fa285af5870ecfb79ad  testdata/wycheproof/mldsa_87_sign_noseed_test.json
6e801c2916fee64e71cd845928513726cdbfe688ef41be4544e472e4d8742c8e  testdata/wycheproof/mldsa_87_sign_seed_test.json
54adffe10f6dad7941ffd97f77ad4e5c85cb3a54d44cf5ce1c95cb1757b9ba14  testdata/wycheproof/mldsa_87_verify_test.json
```
