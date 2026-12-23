# Tests, known answers and planted bugs

The evidence beyond the proofs: the test suites that run on the verified driver, the twin's
known answers and what they miss, and the bugs planted to show that the checks can fail.
[CLAIMS.md](CLAIMS.md) says what each of these supports.

## The tests

All run on the verified driver (`bazel-bin/cli/mldsacli`), and all pass. The counts for
`tests/vectors.py` are driver checks (a request and its answer); one source vector can give more
than one. Those for `tests/openssl.py` are its assertions, each about an answer of the driver or
of OpenSSL, and the script fails unless every round makes all 21 of them.

| Suite | ML-DSA-65 | ML-DSA-87 | What it covers |
|---|---|---|---|
| NIST ACVP (`tests/vectors.py`) | 70 | 70 | key generation (25); signing through the external, pure interface with a context, deterministic (15) and hedged with ACVP's rnd (15); verification (15) |
| Wycheproof | 405 | 418 | signing from a seed and from an expanded key: deterministic, hedged, empty and longest contexts, contexts of 256 bytes (refused with `ContextTooLongError`), keys of the wrong length, keys with s1 or s2 out of range (`InvalidPrivateKey`, refused with `InvalidSigningKey`), boundary cases and long runs of the rejection loop; key generation from each seed, checked against the published key; verification: modified signatures, hints out of order, repeated, with non-zero padding or more than ω, z out of range, zero public keys, a missing reduction, and keys and signatures of the wrong length |
| Key policy | 8 | 8 | keys made from an ACVP key with the first coefficient of s1, or of s2, set to η or −η (signed: the answer must be a well-formed signature, which these tests don't check further), or to −η − 1 or the lowest value the encoding allows (refused with `InvalidSigningKey`) |
| C2SP CCTV accumulated test | 100 and 10,000 key pairs | 100 and 10,000 | over deterministic key pairs from a SHAKE-128 stream, a hash of each verification key and of a deterministic signature of the empty message, with a check that each signature verifies |
| OpenSSL 3.5 interoperability (`tests/openssl.py`) | 525 per seed | 525 per seed | 25 rounds from a seeded generator, each with a fresh ξ: equal verification and signing keys; equal signatures, deterministic with the empty context and with one of 1 to 255 bytes, and hedged with a given rnd (OpenSSL's `test-entropy`), over messages of 0 to 8192 bytes; each side verifying the other's; a bit of the signature, the message or the context changed, rejected by both; a 256-byte context, refused by both (the driver's `sign` with `ContextTooLongError`, OpenSSL by rejecting the parameter) |

The driver reproduces CCTV's published hashes for 100 and 10,000 tests of both sets
(`testdata/cctv/PROVENANCE.md`): `accumulate 65 10000` gives
`5ff5e196f0b830c3b10a9eb5358e7c98a3a20136cb677f3ae3b90175c3ace329` and `accumulate 87 10000`
gives `80a8cf39317f7d0be0e24972c51ac152bd2a3e09bc0c32ce29dd82c4e7385e60`, in 7.7 s and 9.3 s.

## Not run

Not run, since the API doesn't offer them: ACVP's HashML-DSA groups (45 vectors a set),
its internal-interface groups (90 a set), Wycheproof's tests that give only μ (27 a set), and
everything for ML-DSA-44.

## The twin's known answers, and what they miss

The 129 theorems are each checked by AnTT's
kernel running the twin on the vector, or, for a whole function too costly for one `refl`, by
joining such theorems at its hashes and samples. They cover key generation, deterministic and
hedged signing (with passes of the signing loop rejected by ‖z‖∞, by ‖r₀‖∞ and by the count of
1's in h), verification of valid and modified signatures, and HintBitUnpack's refusals. No
answer rejects a pass for ‖ct₀‖∞ ≥ γ₂ (that branch is checked by reading alone; for ML-DSA-65
and ML-DSA-87 no pass can be, since c has τ coefficients ±1 and t₀'s are at most 2^12 in size,
so ‖ct₀‖∞ ≤ 2^12·τ, 200,704 or 245,760, below γ₂ = 261,888; for ML-DSA-44 it can be), runs a message
that is not a whole number of bytes, or runs ML-DSA-44's signing or verifying, HashML-DSA (not
defined) or the external-μ interface ([SPEC-REVIEW.md](SPEC-REVIEW.md#evidence-beyond-the-reading)).

## Planted bugs

On 23 December 2026 the ten checks in `tools/plant_verify.py` all failed at
the expected proof. They cover the hint error, both early refusals of
Algorithm 8, both outcomes of its final comparison, the context error,
the parameter set in each wrapper and the order of the message and context
in each wrapper. [PROOFS.md](PROOFS.md#verification) lists the declarations.
[REPRODUCING.md](REPRODUCING.md#checking-the-verification-contracts) gives the commands.

By hand during development (the patches are not in this repository), each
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

Twenty-six bugs that keep the code memory-safe and in range but break a functional contract (a
wrong Montgomery constant, UseHint taking r₀ ≥ 0 for r₀ > 0, Power2Round and Decompose's
corrections off by one, a norm check against bound − 1, swapped nibbles, shifts off by one,
units or chunks taken in the wrong order, a t1 encoder that stops after half its bytes, a hint
decoder that accepts repeated indices, and others) each failed the build, and so did a contract restated wrongly (2^-32 + 1 for 2^-32)
([PROOFS.md](PROOFS.md) has the table). Ten bugs planted in the twin (a wrong 2^d or
γ₂, M′ without the context's length, wrong counters in the signing loop and ExpandMask, the XOF
read one bit late, and others) each failed its known answers
([SPEC-REVIEW.md](SPEC-REVIEW.md) has the table).

[Key generation mutations](PROOFS.md#key-generation-mutations) exercise the samplers,
seed expansion, polynomial operations, signing key encoding and both public
entry points. Run them with `python3 -I tools/plant_verify.py --keygen`.

At [`4bba3e0`](https://github.com/mikekelly/rattle-mldsa/commit/4bba3e01f55173e9b1780b80059f7ec7afe050ac),
the integrated checker rejected all 43 changes at the expected proof goals.
These comprised the ten verification changes, twelve for key generation and
[21 for signing](PROOFS.md#signing-mutations), including the loop seed and
the two public seed-based signing policies. Each group started with a clean
trial and used disposable copies. The KeyGen and signing probes check the
selected function against its callees' contracts. The [full build](REPRODUCING.md#integrated-keygen-and-signing-build)
checked the callees and the driver verdict.

At [`77090fa`](https://github.com/mikekelly/rattle-mldsa/commit/77090fabb5f802b8620b78996882753040fd51d3)
the [exact signing probes](PROOFS.md#exact-signing-mutations) were checked
in groups, with a clean baseline for each group. All 22 changes failed at
the named proof. The nine proof-module changes were also checked during
integration. All 21 earlier signing probes were rerun. The altered response
threshold now fails earlier, in `SignStep.candidate-code`. The updated
matcher checks that declaration. All 65 patch patterns matched once each.

Run `python3 -I tools/plant_verify.py --exact` with the [prepared
runner](REPRODUCING.md#checking-the-first-accepted-signing-candidate).
The [full build](REPRODUCING.md#exact-signing-build) checks the original
source and the driver verdict.

With the generated-key proof at `165b58d`, two more `--exact` probes
replace the impossible `InvalidSigningKey` outcome in the public `seeded`
clauses with `RejectionSamplingError`. Both failed at the intended clauses.
This brings the exact signing suite to 24 and the combined patch set to 67.
