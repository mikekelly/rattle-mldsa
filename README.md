# rattle-mldsa

ML-DSA-65 and ML-DSA-87, the post-quantum signature scheme of
[FIPS 204](https://csrc.nist.gov/pubs/fips/204/final), written in
[Rattle](https://github.com/anthropics/rattle): a Rust dialect whose programs carry
machine-checked proofs, checked by its proof assistant, AnTT.

The code is ported from the portable implementation of Cryspen's
[libcrux-ml-dsa](https://github.com/cryspen/libcrux/tree/ba253df469d8/libcrux-ml-dsa)
(version 0.0.13). Beside it is a specification of FIPS 204 written in AnTT from the standard
itself (the twin), which the proofs and known answers cite. SHA-3 and SHAKE come from
[rattle-sha3](https://github.com/mikekelly/rattle-sha3).

**Research code.** Key generation and verification are proved against the bounded
twin. Signing agrees with its first 814 attempts, subject to the library's
expanded-key check. This code is unaudited and has no constant-time proof.
See [the claims](docs/CLAIMS.md).

## At a glance

- **Proved:** safety. All of `mldsa` is `#[total]` (no panic, every index in bounds, no
  overflow, every loop ends), including both signing paths for both parameter sets.
- **Proved** for both sets, both signing paths enforce the context limit and key policy
  against the twin's skDecode. For `sign_from_seed` the key is the result of the twin's
  KeyGen_internal. [Every generated key passes this check](docs/PROOFS.md#why-a-generated-signing-key-always-passes).
  Both APIs write zeros on error.
- **Proved** for in-range keys and contexts of at most 255 bytes, the public signers
  write exactly the bytes of the first accepted FIPS 204 twin candidate for the
  given message, context and randomness. They return `RejectionSamplingError`
  exactly when the first 814 attempts all fail. The twin can keep trying
  after that point. See [the signing proof](docs/PROOFS.md#signing-from-a-key-or-seed).
- **Proved** (the `prove!`s: checked, not claimed): the coefficient bounds that libcrux's
  annotations state, and those that libcrux leaves unproved, hold.
- **Proved:** the arithmetic, rounding, hint, norm-check and encoding kernels compute the
  twin's functions (Montgomery and Barrett reduction, Power2Round, Decompose, UseHint, the bit
  packings, pkEncode, sigEncode and sigDecode, and more). The NTT, inverse NTT, ExpandA,
  ExpandS, ExpandMask, SampleInBall and SHAKE wrappers also have functional contracts.
- **Proved** for every 32-byte seed, the two public `generate_key_pair` functions
  produce the verification and signing keys of the FIPS 204 twin's Algorithm 6.
  The sampler limits per polynomial are 2^64 candidates for RejNTTPoly
  and 2^64 bytes for RejBoundedPoly. At exhaustion any unfilled tail stays zero.
- **Proved** against the FIPS 204 twin, `ml_dsa_65::verify` and `ml_dsa_87::verify`
  give Algorithm 3's answer for every key and signature of the prescribed sizes and every
  message and context. This includes the distinct error for contexts longer than 255 bytes.
  The two verification samplers take the twin's 2^64 bounds.
- **Proved:** the test driver's MIR meets the contract of every call it makes, and every run of
  its executable has no undefined behavior, for any input. The tests run that executable.
- **Proved**, by `refl`: the twin gives the published answers in 129 theorems, from NIST ACVP,
  Wycheproof, FIPS 204's tables and libcrux's unit tests.
- **Reviewed** line by line: the twin says what FIPS 204 says, on inputs of the lengths that
  FIPS 204 states, and given that its unbounded loops end within 2^64 passes.
- **Tested** signing against NIST ACVP, Wycheproof and C2SP CCTV's accumulated hashes.
- **Tested only:** interoperability with OpenSSL 3.5's ML-DSA. From the same seed both make the
  same keys and byte-identical deterministic and hedged signatures, and each verifies the
  other's.

These are summaries. [docs/CLAIMS.md](docs/CLAIMS.md) has each claim in full, with its
qualifications, and says what you must read and trust to believe it.

## Quick start

You need an x86-64 Linux host with AVX2, and Rattle's compiler, which is built from source
(Rattle publishes no binaries):

1. Clone [anthropics/rattle](https://github.com/anthropics/rattle) next to this repository, as
   `../rattle`, and check out commit `3237c1496bb7566637d2bacf51c67d8c984d4e56`.
2. Build its compiler by following its
   [README](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/README.md).
   In `../rattle/rattle`, that comes to
   `(cd ../antt && rustup target add x86_64-unknown-linux-musl)` and then `./bootstrap.sh`.
   It takes hours. The build is reproducible, so `../rattle/rattle/build/rattle` should have
   SHA-256 `f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0`.
3. Install [Bazelisk](https://github.com/bazelbuild/bazelisk) as `bazel`. Bazel fetches
   rattle-sha3 itself.

Then check the proofs and run the tests:

```sh
bazel build //fips204 //mldsa //cli:mldsacli          # exit 0: the proofs check, and the driver has its verdict
bazel build //fips204/kats:fips204_kats                # the twin's 129 known answers (about 10 minutes)
python3 -I tests/vectors.py bazel-bin/cli/mldsacli     # ACVP, Wycheproof, key policy and CCTV
python3 -I tests/openssl.py bazel-bin/cli/mldsacli     # interoperability: needs OpenSSL 3.5 or later
echo "accumulate 87 10000" | bazel-bin/cli/mldsacli    # 80a8cf39…
```

A build that exits 0 means that every proof checked. Each test script prints one line per
suite, of the form `ML-DSA-65 Wycheproof: N of N driver checks passed`, and exits 0 only if
every check passed. `bazel build //...` builds everything.
[docs/REPRODUCING.md](docs/REPRODUCING.md) has the full steps, the expected hashes and the
build times.

## Using it

The API is deterministic: the caller supplies the randomness.

```rust
ml_dsa_65::generate_key_pair(randomness: [u8; 32], signing_key: &mut [u8; 4032], verification_key: &mut [u8; 1952])
ml_dsa_65::sign(signing_key: &[u8; 4032], message: &[u8], context: &[u8], randomness: [u8; 32],
                signature: &mut [u8; 3309]) -> Result<(), SigningError>
ml_dsa_65::sign_from_seed(seed: [u8; 32], message: &[u8], context: &[u8], randomness: [u8; 32],
                          signature: &mut [u8; 3309]) -> Result<(), SigningError>
ml_dsa_65::verify(verification_key: &[u8; 1952], message: &[u8], context: &[u8],
                  signature: &[u8; 3309]) -> Result<(), VerificationError>
// and the same in ml_dsa_87, with signing keys of 4896 bytes, verification keys of 2592
// and signatures of 4627
```

`generate_key_pair` is ML-DSA.KeyGen_internal (FIPS 204, Algorithm 6), `sign` is ML-DSA.Sign
(Algorithm 2, pure ML-DSA with a context), and `verify` is ML-DSA.Verify (Algorithm 3). With
all-zero `randomness`, signing is the deterministic variant; with fresh random bytes, the hedged
one. HashML-DSA, ML-DSA-44 and the internal interface (signing a given M′ or μ) are not provided.

Three things to know before building on it, each set out in [docs/USAGE.md](docs/USAGE.md):

- It is a component for building a module, not a module itself: the caller must draw fresh
  randomness from an approved generator. This repository does not establish FIPS module
  compliance or validation.
- The library erases nothing, and nothing about erasure is verified.
- `sign` refuses keys whose s1 or s2 is out of range (`InvalidSigningKey`), which narrows the
  keys it accepts beyond FIPS 204 and beyond libcrux.

The test driver, `cli/mldsacli`, answers one request per line on stdin (`keygen`, `sign`,
`sign-seed`, `verify`, `accumulate`); [its protocol](docs/USAGE.md#the-drivers-protocol) is in
the same document.

## Documentation

| Document | Contents |
|---|---|
| [docs/CLAIMS.md](docs/CLAIMS.md) | The full claims table: what is proved, reviewed and tested only, with every qualification; [constant time](docs/CLAIMS.md#constant-time); [what to trust](docs/CLAIMS.md#what-to-trust) |
| [docs/USAGE.md](docs/USAGE.md) | The API in FIPS 204's terms, the key policy, why this is not a FIPS module, erasure, and the driver's protocol |
| [docs/TESTING.md](docs/TESTING.md) | The test suites and their counts, what is not run, the twin's known answers and what they miss, and the [planted bugs](docs/TESTING.md#planted-bugs) |
| [docs/REPRODUCING.md](docs/REPRODUCING.md) | Building Rattle and this repository, the expected hashes, and build times |
| [docs/PROOFS.md](docs/PROOFS.md) | Each functional contract, what it means in FIPS 204's terms, how it is proved, and the bugs planted against it |
| [docs/PORTING.md](docs/PORTING.md) | Every change from libcrux, what is not ported, the [key policy](docs/PORTING.md#the-key-policy-s1-and-s2-in--η-η), and [constant time](docs/PORTING.md#constant-time) in detail |
| [docs/SPEC-REVIEW.md](docs/SPEC-REVIEW.md) | The review of the twin against FIPS 204: its known answers, where it departs from the standard's text, and the bugs planted in it |
| [SOURCES.md](SOURCES.md) | Where the third-party code and test vectors came from, with commits and hashes |

## Layout

| Path | Contents |
|---|---|
| `fips204/specs/Fips204.antt` | The twin: FIPS 204 in AnTT, on rattle-sha3's FIPS 202 twin |
| `fips204/kats/` | Known-answer tests as theorems about the twin (generated by `tools/antt_kats_204.py`) |
| `mldsa/` | The port: `src/` (from libcrux-ml-dsa's `src/`), `specs/Lib.antt` (the definitions that contracts use, among them how the code's integers are read as the twin's) and `proofs/` |
| `cli/` | The test driver: a proved program, whose verdict covers the executable that the tests run |
| `tests/vectors.py` | The ACVP, Wycheproof, key-policy and CCTV tests |
| `tests/openssl.py` | Interoperability with OpenSSL 3.5 |
| `testdata/` | NIST ACVP and Wycheproof vectors, and CCTV's hashes; `SOURCES.md` has their commits and hashes |
| `tools/` | The known-answer generator and the reference ML-DSA that it computes the joins' values with |
| `third_party/libcrux-ml-dsa/` | The libcrux sources that were ported, for side-by-side reading |
| `docs/` | The claims (`CLAIMS.md`), the API's limits and the driver's protocol (`USAGE.md`), the tests and planted bugs (`TESTING.md`), building (`REPRODUCING.md`), the review of the twin against FIPS 204 (`SPEC-REVIEW.md`), the functional contracts and how they are proved (`PROOFS.md`), and every change from libcrux, what is not ported, and constant time (`PORTING.md`) |

## Related projects

- [rattle-crypto](https://github.com/mikekelly/rattle-crypto): the index of these Rattle
  cryptography repositories, and how they fit together.
- [rattle-sha3](https://github.com/mikekelly/rattle-sha3): SHA-3 and SHAKE (FIPS 202), which
  this repository depends on, for the code and for the twin.
- [rattle-composite-mldsa](https://github.com/mikekelly/rattle-composite-mldsa): composite
  ML-DSA signatures, built on this repository.
- [rattle-mlkem](https://github.com/mikekelly/rattle-mlkem): ML-KEM (FIPS 203), whose kernels
  cite a FIPS 203 twin in the same way.

## License

This repository is under the MIT License ([LICENSE](LICENSE)), except for material from other
projects, which keeps its own licence. [NOTICE](NOTICE) lists the sources.

- Files ported from libcrux keep libcrux's Apache-2.0 licence, and say so in their headers:
  the files of `mldsa/src/`. The licence text is in
  [third_party/libcrux-ml-dsa/LICENSE](third_party/libcrux-ml-dsa/LICENSE).
- The twin, `fips204/`, is written from FIPS 204 for this repository, under its MIT licence; its
  known answers quote values from the test vectors below and from libcrux's unit tests.
- `MODULE.bazel` and `.bazelrc` copy some of Rattle's settings, and those keep Rattle's
  Apache-2.0 licence ([third_party/rattle/LICENSE.txt](third_party/rattle/LICENSE.txt)).
- The test vectors keep their own terms: NIST's ACVP files come with NIST's notice
  ([third_party/acvp/NOTICE.txt](third_party/acvp/NOTICE.txt)), Wycheproof's are Apache-2.0
  ([testdata/wycheproof/LICENSE](testdata/wycheproof/LICENSE)), and CCTV's are CC0 1.0.
