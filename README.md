# rattle-mldsa

ML-DSA-65 and ML-DSA-87 (FIPS 204) in [Rattle](https://github.com/anthropics/rattle), ported
from the portable implementation of Cryspen's
[libcrux-ml-dsa](https://github.com/cryspen/libcrux/tree/ba253df469d8/libcrux-ml-dsa)
(version 0.0.13). SHA-3 and SHAKE come from
[rattle-sha3](https://github.com/mikekelly/rattle-sha3).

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

`generate_key_pair` is ML-DSA.KeyGen_internal (FIPS 204, Algorithm 6) on the 32-byte seed ξ.
`sign` is ML-DSA.Sign (Algorithm 2), pure ML-DSA, with M′ = 0 ‖ |ctx| ‖ ctx ‖ M and the
caller's `randomness` as rnd: all zeros gives the deterministic variant, and fresh random bytes
the hedged one. `sign_from_seed` signs with the signing key that `seed` expands to. `verify` is
ML-DSA.Verify (Algorithm 3). A context longer than 255 bytes is an error from both, never a
panic. Signing also fails, with `RejectionSamplingError`, if all 814 attempts of its rejection
loop are rejected (FIPS 204, Appendix C), which happens with probability at most 2^-256.
HashML-DSA, ML-DSA-44 and the internal interface (signing a given M′ or μ) are not provided.

`sign` returns `InvalidSigningKey` if s1 or s2 in the expanded signing key holds a coefficient
outside [-η, η]. That narrows the keys it accepts beyond FIPS 204, which doesn't require the
check, and beyond libcrux, which signs with them ([docs/PORTING.md](docs/PORTING.md#the-key-policy-s1-and-s2-in--η-η)).
t0 needs no check: every encoding of it decodes in range. Verification checks the hint encoding
and the bound on z.

These are deterministic primitives. FIPS 204 puts the generation of randomness inside the
cryptographic module, and asks that intermediate values be destroyed. So this library is a
component for building a module (which must draw fresh randomness from an approved generator
and wipe intermediates), not a module itself. This repository does not establish FIPS module
compliance or validation.

## What is proved, and what is only tested

The library passes Rattle's proof check and declares no axioms. A library's contracts count
once a proved program uses them (the threat model's
["Unlinked libraries"](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md#known-holes)).
The test driver, `cli/mldsacli`, is such a program: it calls every public function, and has a
verdict. Its MIR is proved with the library's contracts holding at every call it makes, and its
executable refines its MIR (Rattle's
[backend theorem](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/compiler/backend/refinement/README.md)).
Rattle's
[guarantee](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md#what-a-verified-build-guarantees)
is that every run of that executable has no undefined behavior, for any input (it may still
abort if it runs out of a resource such as stack). The tests run that executable.

| Claim | Status | Where |
|---|---|---|
| All of `mldsa` is `#[total]` except the three rejection samplers whose loops have no bound (RejNTTPoly, RejBoundedPoly and SampleInBall) and their callers: no panic, every index in bounds, no overflow, every loop ends. The samplers and their callers, the eight public functions among them, are `#[partial]` and `#[never_panics]`: they never panic, but their termination is not proved. Signing's own loop is bounded (814 attempts) and proved to end | **Proved** | `mldsa/src/`, `mldsa/proofs/` |
| The coefficient bounds that libcrux's hax annotations and `debug_assert!`s state hold, as a `requires`, `ensures`, loop invariant or `prove!`: the NTT's bound after each layer, the inverse NTT's, Montgomery and Barrett reduction's, the ranges of Power2Round, Decompose, the hints and every decoder; and also the bounds that libcrux leaves unproved (its matrix products and the generic layers), such as \|A·ŝ1 + s2\| ≤ 4,211,182 and, for a signature that signing returns, z in (−γ1, γ1] and at most ω ones in the hint, so that the encoder stays in its section | **Proved** | `mldsa/src/`, `mldsa/proofs/`; [docs/PORTING.md](docs/PORTING.md) lists them |
| `sign` signs only with an s1 and s2 whose coefficients, as decoded, are all in [-η, η]: the check's contract says that it passes only then, and `sign` returns `InvalidSigningKey` when it fails. That it refuses every key out of range is tested, not proved | **Proved** (that direction) | `mldsa/src/ml_dsa_generic.rt` (`secret_vectors_in_range`) |
| The driver's MIR meets the contract of every call it makes into `mldsa`, `sha3` and `keccak`, and every run of its executable, which refines that MIR, has no undefined behavior, for any input | **Proved**: the driver's verdict | `cli/` |
| Key generation, signing and verification compute FIPS 204's functions | **Tested only**: no function has a functional contract yet (hax's functional postconditions are not ported) | `tests/` |

## The tests

All run on the verified driver (`bazel-bin/cli/mldsacli`), and all pass. The counts are driver
checks (a request and its answer); one source vector can give more than one.

| Suite | ML-DSA-65 | ML-DSA-87 | What it covers |
|---|---|---|---|
| NIST ACVP (`tests/vectors.py`) | 70 | 70 | key generation (25); signing through the external, pure interface with a context, deterministic (15) and hedged with ACVP's rnd (15); verification (15) |
| Wycheproof | 405 | 418 | signing from a seed and from an expanded key: deterministic, hedged, empty and longest contexts, contexts of 256 bytes (refused), keys of the wrong length, keys with s1 or s2 out of range (`InvalidPrivateKey`, refused), boundary cases and long runs of the rejection loop; key generation from each seed, checked against the published key; verification: modified signatures, hints out of order, repeated, with non-zero padding or more than ω, z out of range, zero public keys, a missing reduction, and keys and signatures of the wrong length |
| Key policy | 8 | 8 | keys made from an ACVP key with the first coefficient of s1, or of s2, set to η or −η (signed), or to −η − 1 or the lowest value the encoding allows (refused) |
| C2SP CCTV accumulated test | 100 and 10,000 key pairs | 100 and 10,000 | over deterministic key pairs from a SHAKE-128 stream, a hash of each verification key and of a deterministic signature of the empty message, with a check that each signature verifies |

The driver reproduces CCTV's published hashes for 100 and 10,000 tests of both sets
(`testdata/cctv/PROVENANCE.md`): `accumulate 65 10000` gives
`5ff5e196f0b830c3b10a9eb5358e7c98a3a20136cb677f3ae3b90175c3ace329` and `accumulate 87 10000`
gives `80a8cf39317f7d0be0e24972c51ac152bd2a3e09bc0c32ce29dd82c4e7385e60`, in 7.7 s and 9.3 s.

**Not run**, since the API doesn't offer them: ACVP's HashML-DSA groups (45 vectors a set),
its internal-interface groups (90 a set), Wycheproof's tests that give only μ (27 a set), and
everything for ML-DSA-44.

**Planted bugs.** By hand during development (the patches are not in this repository), each
of these failed the proof check, and was reverted:

- signing that accepts a hint with ω + 1 ones (`ones_in_hint > max_ones_in_hint + 1`): the
  loop invariant that a found hint has at most ω ones fails, and with it the encoder's
  precondition, whose writes would leave the hint section;
- the mask sampled into `mask[0..rows_in_a]` instead of `mask[0..columns_in_a]`: the slice's
  bounds (ML-DSA-87 has 8 rows and 7 columns) and the sampler's length precondition fail;
- Decompose's corner case dropped (`result & 31` for `result & 15`, so r1 = 16 is kept): the
  proof that r1 is in [0, 15], which the 4-bit commitment encoding needs, no longer checks;
- the signature decoder without its check that a row's hint count is at most ω: two
  out-of-bounds reads of the hint section (Wycheproof's "too many hints" vectors) fail to
  prove;
- the key policy's bound for η = 2 set to 4 instead of 3, and its two results joined with `||`
  instead of `&&`: each fails the check's contract.

## Constant time

Rattle makes no claim about timing. The port keeps libcrux's branch-free code on secret data,
adds no branch, index or division that depends on a secret, and lists every change to
instruction shape in [docs/PORTING.md](docs/PORTING.md). Signing's rejection loop is not
constant time, by design: how many attempts it makes, and which check rejected each, are
public in FIPS 204's analysis. The timing that libcrux accepts elsewhere (the rejection
samplers, `compute_one_hint`'s short-circuit test) is kept, and listed there too. Not done:
reading the optimized driver's machine code, or a mechanical secret-tracking check.

## Layout

| Path | Contents |
|---|---|
| `mldsa/` | The port: `src/` (from libcrux-ml-dsa's `src/`), `specs/Lib.antt` (the definitions that contracts use) and `proofs/` |
| `cli/` | The test driver: a proved program, whose verdict covers the executable that the tests run |
| `tests/vectors.py` | The ACVP, Wycheproof and CCTV tests |
| `testdata/` | NIST ACVP and Wycheproof vectors, and CCTV's hashes; `SOURCES.md` has their commits and hashes |
| `third_party/libcrux-ml-dsa/` | The libcrux sources that were ported, for side-by-side reading |
| `docs/PORTING.md` | Every change from libcrux, and why; what is not ported; constant time |

## The driver's protocol

Each line on stdin is a request and gets one line on stdout. Fields are separated by single
spaces; hex is read in either case and printed in lower case; an empty field is an empty byte
string. SET is `65` or `87`.

| Request | Answer |
|---|---|
| `keygen SET SEEDHEX` | `PKHEX SKHEX` |
| `sign SET SKHEX MSGHEX CTXHEX RNDHEX` | `SIGHEX`, or `invalid` for a key of the wrong length, a key whose s1 or s2 is out of range, or a context over 255 bytes |
| `sign-seed SET SEEDHEX MSGHEX CTXHEX RNDHEX` | `SIGHEX` or `invalid` |
| `verify SET PKHEX MSGHEX CTXHEX SIGHEX` | `valid` or `invalid` (also for a key or signature of the wrong length) |
| `accumulate SET N` | CCTV's accumulated hash over N tests (N below 10^9), or `mismatch` |

A malformed request (an unknown request or set, a wrong number of fields, bad hex, or a seed
or rnd that isn't 32 bytes) stops the driver with exit status 2; an input or output error gives
status 1.

## Building and testing

Rattle publishes no binaries, so build its compiler from source. Clone
[anthropics/rattle](https://github.com/anthropics/rattle) next to this repository, as
`../rattle`, check out commit `3237c1496`, and follow its
[README](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/README.md).
Its build is reproducible, so `../rattle/rattle/build/rattle` should have SHA-256
`f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0`. Bazel fetches rattle-sha3
itself, at the commit pinned in `MODULE.bazel`.

Then, with [Bazelisk](https://github.com/bazelbuild/bazelisk) as `bazel`:

```sh
bazel build //mldsa //cli:mldsacli                    # exit 0: the proofs check, and the driver has its verdict
python3 -I tests/vectors.py bazel-bin/cli/mldsacli     # ACVP, Wycheproof and CCTV
echo "accumulate 87 10000" | bazel-bin/cli/mldsacli    # 80a8cf39…
```

On 8 cores, `bazel build //mldsa` took 1 min 43 s for us with Rattle's standard library and
rattle-sha3 already checked, and the driver a few seconds more. Settings for one machine, such
as `--jobs`, go in an untracked `user.bazelrc`. While editing proofs,
`bazel run //mldsa:mldsa.dev -- --only PREFIX` checks a part in seconds.

## What to trust

To believe the proved claims, read the contracts in `mldsa/src/` and the definitions that they
use in `mldsa/specs/Lib.antt` (`valid_params`, the bounds `bounded`, `ranged`, `units_bounded`,
`polys_bounded`, `polys_ranged`, `rows_ranged`, `ntt_bound` and `mont_of`, and `sums`). Nothing
in `proofs/` needs reading, since AnTT checks it. Beyond that, the claims rest on Rattle's
[trusted base](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md),
which includes its front end, AnTT, and a model of x86 and Linux. That the code computes ML-DSA
rests on the tests.

## Licences

This repository is under the MIT License ([LICENSE](LICENSE)), except for material from other
projects, which keeps its own licence. [NOTICE](NOTICE) lists the sources.

- Files ported from libcrux keep libcrux's Apache-2.0 licence, and say so in their headers:
  the files of `mldsa/src/`. The licence text is in
  [third_party/libcrux-ml-dsa/LICENSE](third_party/libcrux-ml-dsa/LICENSE).
- `MODULE.bazel` and `.bazelrc` copy some of Rattle's settings, and those keep Rattle's
  Apache-2.0 licence ([third_party/rattle/LICENSE.txt](third_party/rattle/LICENSE.txt)).
- The test vectors keep their own terms: NIST's ACVP files come with NIST's notice
  ([third_party/acvp/NOTICE.txt](third_party/acvp/NOTICE.txt)), Wycheproof's are Apache-2.0
  ([testdata/wycheproof/LICENSE](testdata/wycheproof/LICENSE)), and CCTV's are CC0 1.0.
