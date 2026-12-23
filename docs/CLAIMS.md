# Claims: what is proved, and what is only tested

The full statement of what this repository claims, with each claim's status and where it is
established. The [README](../README.md) summarises it; this page is the authority.
[TESTING.md](TESTING.md) has the tests behind the "Tested only" rows and the planted bugs, and
[PROOFS.md](PROOFS.md) each functional contract.

## The claims

The KeyGen rows below describe the guarantees of a successful linked build.
A focused trial alone leaves those claims open. [REPRODUCING.md](REPRODUCING.md)
records the build evidence by milestone.

Each library passes Rattle's proof check and declares no axioms. A library's contracts count
once a proved program uses them (the threat model's
["Unlinked libraries"](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md#known-holes)).
The test driver, `cli/mldsacli`, is such a program: it calls every public function, and has a
verdict. Its MIR is proved with the library's contracts holding at every call it makes, and its
executable refines its MIR (Rattle's
[backend theorem](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/compiler/backend/refinement/README.md):
every fair run of the driver's executable corresponds to a fair run of its MIR, unless the
process is killed; the runtime's own memory/thread/waiting calls aside; resource-exhaustion
aborts allowed). Rattle's
[guarantee](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md#what-a-verified-build-guarantees)
is that every run of that executable has no undefined behavior, for any input (it may still
abort if it runs out of a resource such as stack). That executable is the one that the tests
run; what it prints is checked by the tests.

| Claim | Status | Where |
|---|---|---|
| All of `mldsa` except signing is `#[total]`. No panic, every index in bounds, no overflow, every loop ends. RejNTTPoly, RejBoundedPoly and SampleInBall use the twin's 2^64 bounds ([PORTING.md](PORTING.md)). Key generation and verification are total. Only signing and its callers remain `#[partial]` and `#[never_panics]`. Signing starts at most 814 rejection-sampling attempts: the bounds on its attempt counter (at most 814) and on the mask's domain separator (at most 7 per attempt) are proved, and if the samplers return, the loop ends with a signature or `RejectionSamplingError`. That signing terminates is not proved | **Proved** | `mldsa/src/`, `mldsa/proofs/` |
| The coefficient bounds that libcrux's hax annotations and `debug_assert!`s state hold, as a `requires`, `ensures`, loop invariant or `prove!`: the NTT's bound after each layer, the inverse NTT's, Montgomery and Barrett reduction's, the ranges of Power2Round, Decompose, the hints and every decoder; and also the bounds that libcrux leaves unproved (its matrix products and the generic layers), such as \|A·ŝ1 + s2\| ≤ 4,211,182 and, for a signature that signing returns, z in (−γ1, γ1] and at most ω ones in the hint, so that the encoder stays in its section. Those stated as a `requires`, `ensures` or loop invariant are part of the theorems. A `prove!` is a hint that Rattle's generated proof must discharge where it is reached, but by Rattle's threat model ("What isn't claimed") it is no part of any theorem | **Proved** (the `prove!`s: checked, not claimed) | `mldsa/src/`, `mldsa/proofs/`; [PORTING.md](PORTING.md) lists them |
| The key policy's check, `secret_vectors_in_range`, which signing runs on s1 and s2 between decoding them and their NTT, returns true exactly when every decoded coefficient is in [-η, η]. That signing returns `InvalidSigningKey` when the check fails, and only then, is not in any contract: `sign_internal`, `sign_mut` and the public `sign` have no functional postcondition. It is read in the code (one `if` on the check's result) and tested (the key-policy and Wycheproof tests in [TESTING.md](TESTING.md#the-tests)) | **Proved** for the check; reviewed and tested for its use by `sign` | `mldsa/src/ml_dsa_generic.rt` (`secret_vectors_in_range`) |
| The driver's MIR meets the contract of every call it makes into `mldsa`, `sha3` and `keccak`, and every run of its executable, which refines that MIR, has no undefined behavior, for any input | **Proved**: the driver's verdict | `cli/` |
| The twin (FIPS 204 in AnTT, written from FIPS 204) gives the published answers in 129 theorems: whole-function values (ML-DSA.KeyGen_internal, ML-DSA.KeyGen, ML-DSA.Sign, ML-DSA.Sign_internal, ML-DSA.Verify, ML-DSA.Verify_internal) from NIST ACVP and Wycheproof for ML-DSA-65 and ML-DSA-87 (and an ML-DSA-44 key generation), and component values from FIPS 204's tables and Appendix B, libcrux's unit tests and chosen edge cases. Several theorems can come from one vector; [SPEC-REVIEW.md](SPEC-REVIEW.md) lists them | **Proved**, by `refl` (whole functions by joining proved pieces), under AnTT's default step limit | `fips204/kats/` |
| The twin's BitsToBytes and BytesToBits equal those of rattle-sha3's FIPS 202 twin (on every bit string whose length is a multiple of 8, and every byte string) | **Proved** | `fips204/specs/Conversions.antt` |
| The twin says what FIPS 204 says, on inputs of the lengths that FIPS 204 states, and given that its unbounded loops (the three samplers and the signing loop) end within 2^64 passes, where the twin's stop; no known answer comes near that bound. Where FIPS 204 casts an integer into ℤ_q, the twin holds its residue | **Reviewed** line by line | [SPEC-REVIEW.md](SPEC-REVIEW.md) |
| The arithmetic, rounding, hint, norm-check and encoding kernels compute the twin's functions: Montgomery reduction and multiplication (times 2^-32 in ℤ_q), Barrett reduction, add, subtract and the shift by 2^d, as residues mod q; a polynomial's AddNTT, subtraction and MultiplyNTT (times 2^-32), and a vector's sum and difference; Power2Round, Decompose and UseHint per coefficient (for every parameter set with γ₂ = (q − 1)/32); the infinity-norm checks, exactly, and per SIMD unit against the twin's \|w mod± q\|; every SIMD unit's and every polynomial's encoding of t1, t0, s1 and s2 (η = 2 and 4), z and w1, and decoding of t1, t0, s1, s2 and z, as the twin's SimpleBitPack, BitPack, SimpleBitUnpack and BitUnpack; w1Encode; pkEncode and pkDecode's t1; skDecode's s1 and s2; sigEncode, with HintBitPack; and sigDecode, with HintBitUnpack and its refusals (the decoder fails exactly when the twin's sigDecode gives ⊥). Also proved since: the SHAKE wrappers and the XOF's squeezes (H and G); the NTT and the inverse NTT (with the factor 2^32 explicit); `compute_w_approx` (Verify's step 9); SampleInBall; RejNTTPoly and ExpandA (`matrix_flat`); UseHint on a vector (step 10); μ (`derive_message_representative`, step 7). RejBoundedPoly and ExpandS, the KeyGen matrix product and addition, vector Power2Round and skEncode are also proved. MakeHint, ExpandMask and skDecode as a whole have no functional contract | **Proved**: contracts in `mldsa/src/` cite the twin as `fips`. [PROOFS.md](PROOFS.md) lists each, with what it means in FIPS 204's terms and how it is proved. Two kinds of clause carry premises. The norm checks' exact clause (the stored integers against the bound) holds at every call, but their reading as the twin's ‖w mod± q‖∞ assumes coefficients within ±4,190,208, (q − 1)/2: verification's check of z (within 524,288) and the key check (within 11) establish that, but signing's checks of z, r₀ and ct₀ have only the bounds 4,735,466, 4,473,066 and 4,211,178. And sigEncode's and the hint decoder's clauses assume that the hint section, or the hint array, is all zeros on entry, as a premise of the clause, not a `requires`: the zero array in verification is proved (`zero-hints`), while the clearing of the signature by `sign` and `sign_from_seed` is read in the code | `mldsa/src/`, `mldsa/proofs/` |
| Both `ml_dsa_65::verify` and `ml_dsa_87::verify` agree with the FIPS 204 twin's Verify (Algorithm 3) on every fixed-size key and signature and every byte message and context. `Ok` means true, `VerificationContextTooLongError` means ⊥, all other errors mean false, in both directions. The samplers use the twin's 2^64 bounds. This proves the library's part of H-MLDSA-VERIFY at this revision | **Proved** | The public `twin` clauses, `specs.verify_result`, `ml_dsa_generic::verify` and `verify_internal` (Algorithm 8), `proofs/VerifyCode.antt` and `proofs/VerifyTwin.antt` |
| For every 32-byte seed, `ml_dsa_65::generate_key_pair` and `ml_dsa_87::generate_key_pair` produce both byte strings of the FIPS 204 twin's KeyGen_internal (Algorithm 6), independently of the initial output buffers. This is the library's part of H-MLDSA-KEYGEN for the bounded twin. It includes the zero tail if the RejBoundedPoly byte budget is exhausted. | **Proved** | The public and generic `twin` clauses, [the KeyGen proofs](PROOFS.md#key-generation), `proofs/Generic.antt` |
| Signing gives FIPS 204's outputs (H-MLDSA-SIGN) | **Tested only** | `tests/` |
| The driver interoperates with OpenSSL 3.5's ML-DSA, an independent implementation: from the same ξ both make the same keys and the same deterministic and hedged signatures, each verifies the other's, and both reject changed signatures, messages and contexts and refuse a 256-byte context | **Tested only**: on inputs from a seeded generator, and agreement with one other implementation is evidence, not proof | `tests/openssl.py` |

## Constant time

Rattle makes no claim about timing, and neither does this repository: nothing here shows that
any operation's timing is independent of secret data, at the source or in machine code.

What the source does: the port follows libcrux's code on secret data, and
[PORTING.md](PORTING.md#constant-time) lists each change to it. One change adds a
branch on secret data: the key policy's check of s1 and s2, a norm check that can stop at the
first polynomial out of range, and an `if` on its result, which says whether the key is
malformed. The timing that libcrux accepts is kept, and listed there too: signing's rejection
loop (how many attempts it makes, and which check rejected each, which libcrux's comments argue
is safe to reveal, citing §5.5 of the Dilithium round-3 specification, not FIPS 204); the
rejection samplers; and `compute_one_hint`'s short-circuit test
`(low > gamma2) || (low < -gamma2) || (low == -gamma2 && high != 0)`, whose result becomes part of
the signature. The executable comes from Rattle's own code generator, so what a C or Rust
compiler would do with this code says nothing about it. Not done: reading the driver's machine
code, or a mechanical secret-tracking check.

## What to trust

To believe the proved claims, read:

- the contracts in `mldsa/src/` (their `requires` and `ensures`, whose functional clauses cite
  the twin as `fips`), and the definitions that they use in `mldsa/specs/Lib.antt`: the bounds
  (`valid_params`, `bounded`, `ranged`, `units_bounded`, `polys_bounded`, `polys_ranged`,
  `rows_ranged`, `ntt_bound`, `mont_of`, `sums`), and the representation, which says how the
  code's integers, SIMD units and polynomials are read as the twin's elements of ℤ_q, bit
  strings and polynomials (`zq`, `MONT_R_INV`, `power2rounded`, `decomposed`, `norm_below`,
  `unit_bits_of`, `unit_bits`, `unit_bitpack`, `flatten`, `poly`);
- the twin, `fips204/specs/Fips204.antt`, against FIPS 204
  ([SPEC-REVIEW.md](SPEC-REVIEW.md) is our reading of it), and the FIPS 202 twin of
  rattle-sha3 that it builds on;
- for the known answers, the statements of the theorems in `fips204/kats/specs/` against the
  vectors that they cite (AnTT checks the proofs, but not that a statement quotes its vector
  correctly; `tools/antt_kats_204.py` writes them from `testdata/`).

Nothing else in `proofs/` needs reading, since AnTT checks it. Beyond that, the claims rest on
Rattle's
[trusted base](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/docs/THREAT_MODEL.md),
which includes its front end, AnTT, and a model of x86 and Linux. AnTT's native arithmetic on
natural numbers (its built-in `nat` extension, which Rattle's own logic enables) is part of that
base, and matters most for the known-answer tests, which compute with the twin, and for the
functional proofs, whose arithmetic on residues and bytes it decides.
