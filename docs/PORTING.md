# Porting notes: libcrux-ml-dsa to Rattle

The port mirrors the portable implementation of Cryspen's libcrux-ml-dsa (commit
`ba253df469d8`, version 0.0.13; `third_party/libcrux-ml-dsa/` holds the sources) function by
function, with the same names, algorithms and comments, so that the two can be read side by
side. Each file of `mldsa/src/` names the file it comes from, and a `Rattle:` comment marks each
place where it differs. This page lists those differences, what is not ported, and what is
unchanged.

| libcrux-ml-dsa `src/` | Rattle port, `mldsa/src/` |
|---|---|
| `lib.rs` | `lib.rt`, the crate root |
| `ml_dsa_65.rs`, `ml_dsa_87.rs` | `ml_dsa_65.rt`, `ml_dsa_87.rt`: the public API |
| `ml_dsa_generic.rs` | `ml_dsa_generic.rt` |
| `constants.rs`, `types.rs`, `pre_hash.rs` | `constants.rt`, `types.rt`, `pre_hash.rt` (parts) |
| `arithmetic.rs`, `matrix.rs`, `ntt.rs`, `polynomial.rs` | the same names |
| `sample.rs`, `samplex4.rs` | `sample.rt`, `samplex4.rt` |
| `encoding.rs`, `encoding/*.rs` | `encoding.rt`, `encoding/*.rt` |
| `hash_functions.rs` (its `portable` module) | `hash_functions.rt`, on rattle-sha3 |
| `simd.rs`, `simd/traits.rs` | `simd.rt`, `simd/traits.rt` (constants only) |
| `simd/portable.rs`, `simd/portable/*.rs` | `simd/portable.rt`, `simd/portable/*.rt` |

## Layers that are flattened

libcrux is generic over a SIMD backend and a hash backend, and instantiates its generic code
once per parameter set and backend. Only the portable backend is ported, so these layers are
gone and the generic code calls the portable functions directly:

- The `Operations` trait (`simd/traits.rs`), which each SIMD backend implements, is not ported;
  `simd/traits.rt` keeps its constants. `PolynomialRingElement<SIMDUnit: Operations>` is
  `PolynomialRingElement` over the portable `Coefficients`, and each `SIMDUnit::f(…)` is the
  portable `f(…)` (`simd/portable/arithmetic.rt`, `ntt.rt`, `invntt.rt`, `sample.rt`,
  `encoding/*.rt`). `simd/portable.rs`'s `impl Operations for Coefficients` is gone.
- The `X4Sampler` trait (`samplex4.rs`) and the hash traits `shake128::XofX4`,
  `shake256::DsaXof`, `shake256::XofX4` and `shake256::Xof` are not ported; the code calls
  `samplex4::matrix_flat` and the types of `hash_functions::portable` directly.
- `ml_dsa_generic/instantiations.rs` and `ml_dsa_generic/multiplexing.rs`, which pick a backend
  at compile or run time, are not ported.
- libcrux's `ml_dsa_parameter_sets(44, 65, 87)` macro makes a module per parameter set, with
  `const`s and arrays of exactly the set's sizes. Here `ml_dsa_generic.rt` takes a
  `ParameterSet` struct whose fields are those constants, and `ml_dsa_65.rt` and `ml_dsa_87.rt`
  build it (`parameters()`, proved to satisfy `specs.valid_params`, `specs.params_of` for
  the matching set and the three sizes). Every
  array in `ml_dsa_generic.rt` has the largest set's size (ML-DSA-87's: 8 rows, 7 columns, 56
  matrix entries, a 64-byte commitment hash, a 1,024-byte commitment), and the code uses its
  set's part through a slice, `&mut mask[0..p.columns_in_a]`. The same operations run, on the
  same prefix of each array; the rest stays zero.

## Changed for Rattle

| libcrux | Rattle port | Why |
|---|---|---|
| ML-DSA-44, ML-DSA-65 and ML-DSA-87 | ML-DSA-65 and ML-DSA-87 | Out of scope. With it go the branches that only ML-DSA-44 takes: γ2 = 95,232 in `decompose_element` and `use_one_hint`, γ1 = 2^17 (`serialize_when_gamma1_is_2_pow_17`, `deserialize_when_gamma1_is_2_pow_17`, the 576-byte mask buffers of `sample_mask_vector`), and 6-bit commitments (`serialize_6`). Each `match` on γ1, γ2 or the commitment's size that chose between them, with its `unreachable!()` arm, is gone, and the function `requires` the value that ML-DSA-65 and ML-DSA-87 share (γ1 = 2^19, γ2 = 261,888, 4-bit commitments). |
| `debug_assert!(…)` | A `requires`, an `ensures`, a loop invariant in `mldsa/proofs/Invariants.antt`, or a `prove!` in the body | A Rattle assertion is a proof goal, checked at every call instead of at run time. The asserts on lengths and on parameter values (`elements_requested <= 4`, `serialized.len() == 13` and the like) are `requires`. One is looser: `sample_mask_vector`'s `dimension == 4 \|\| dimension == 5 \|\| dimension == 7` is `4 ≤ dimension ≤ 7`, which also admits 6; ML-DSA-65 and ML-DSA-87 pass 5 and 7. |
| hax `#[requires]`, `#[ensures]` and `fstar!` assertions | Contracts in terms of `mldsa/specs/Lib.antt` (below) | Rattle checks its own logic, AnTT, not F*. |
| `cloop!` over `iter()`, `iter().enumerate()`, `chunks_exact(n)` | `for i in 0..n` with indexing; comments name the original form | Iterator adapters are hard to state invariants over. `chunks_exact(n).enumerate()` becomes slices `[n * i..n * i + n]` of the same bytes. |
| `for start_index in (0..matrix.len()).step_by(4)` (`samplex4::matrix_flat`) | `while start_index < matrix.len() { …; start_index += 4 }` | The same reason. |
| `fn round` nested in each NTT and inverse-NTT layer, `fn xy` nested in `sample_up_to_four_ring_elements_flat` | Beside their callers: `ntt_at_layer_0_round`, `invert_ntt_at_layer_1_round`, `outer_3_plus_round`, `xy` | A nested function can't be named in `proofs/`, and each has its own contract. |
| `outer_3_plus::<OFFSET, STEP_BY, ZETA>` (const generics) | `outer_3_plus(re, offset, step_by, zeta)` | Its contract is stated over the three values; each call passes libcrux's constants, and the unrolled layers are otherwise unchanged. |
| `shift_left_then_reduce::<SHIFT_BY>` | `shift_left_then_reduce`, shifting by `BITS_IN_LOWER_PART_OF_T` | libcrux calls it only with 13, and hax requires that. |
| A Rust `as u8` that truncates (`(coefficient >> 8) as u8`, `domain_separator as u8`) | `(… & 0xFF) as u8` where the value may not fit a byte (`simd/portable/encoding/gamma1.rt`, `t0.rt`, `t1.rt`, and the domain separators in `sample.rt`) | A Rattle `as` must keep the value, so a truncation is written as a mask, which the truncation made redundant. |
| `value as u64` of an `i64`, and `… as i32` of the low 32 bits (`montgomery_reduce_element`) | `value.cast_unsigned()`, and `(… as u32).cast_signed()` | The same reinterpreting casts, written so that Rattle's `as` keeps the value. |
| `(t0.values[i], t1.values[i]) = power2round_element(…)`, and the same in `decompose` | `let (t0_i, t1_i) = power2round_element(…);` and two assignments | A destructuring assignment is written as a `let` and the same two stores. |
| `u64::from_le_bytes(randomness[0..8].try_into().unwrap())` (`sample_challenge_ring_element`) | `u64::from_le_bytes([randomness[0], …, randomness[7]])` | The same eight bytes, with no `unwrap` to prove away. |
| SampleInBall's inner loop (`inside_out_shuffle`) rejects a byte past the position being filled, with no bound on how many | A counter, `rejections` (a `u128`), of the bytes rejected for that position; after `SAMPLE_IN_BALL_REJECTION_BOUND` = 2^64 of them the next byte is taken whatever it is | The FIPS 204 twin bounds the loop at 2^64 passes (its departure 1) and takes the byte after them. With the same bound the code computes the twin's SampleInBall on every input, proved, and terminates. The two differ from libcrux only on a seed that rejects 2^64 bytes in a row for one position, which no input comes near (a byte is accepted with probability at least 197/256, since τ ≤ 60 for ML-DSA-65 and ML-DSA-87). |
| RejNTTPoly's loop (`sample_up_to_four_ring_elements_flat`) squeezes until each of its four polynomials has 256 samples, with no bound; `tmp_stack`'s buffers keep the samples of the previous call | A counter per polynomial, `units0` to `units3` (`u64`), of the blocks of 24 bytes (8 candidates) read for it; `rejection_sample_less_than_field_modulus` stops the polynomial once it reaches `REJ_NTT_POLY_UNIT_BOUND` = 2^61 blocks (2^64 candidates), with what it has. Each call clears the four buffers first | The FIPS 204 twin bounds RejNTTPoly's loop at 2^64 passes (its departure 1), one candidate a pass, and returns the polynomial as it is then, with zeros after its samples. With the same bound and zeroed buffers the code computes the twin's RejNTTPoly on every input, proved, and terminates. A candidate is accepted with probability q/2^23 > 0.99, so no input comes near the bound; the clearing writes 4 · 263 words a call. |
| RejBoundedPoly samples four polynomials together until each has 256 coefficients | `sample_four_error_ring_elements` counts four-byte units per stream in four `u64` counters. Each stream stops after `REJ_BOUNDED_UNIT_BOUND` = 2^62 units and retains the zeros in any unfilled positions. | Algorithm 31 in the twin allows 2^64 bytes (departure 1). The bound falls on a SIMD unit boundary, possibly inside a 136-byte SHAKE256 block. Beyond it no candidate is consumed. The unbounded source and this port could differ if a polynomial still has fewer than 256 coefficients after that many bytes. |
| `fn generate_domain_separator((row, column): (u8, u8))` | `fn generate_domain_separator(indices: (u8, u8))` with `let (row, column) = indices;` | So that its contract can name the pair. |
| `PolynomialRingElement::add(&mut a_as_ntt[…], …)`'s right operand passed as `&mut` (`compute_as1_plus_s2`) | Passed as `&` | `add` takes a `&`. |
| Parameters named `result` | `output` (or `result_` in `inside_out_shuffle`) | `result` is the return value in a clause. |
| `pub(super)`, `pub(in …)` | `pub(crate)` | One rule for crate-private items; nothing outside the crate sees more. |
| `ct_declassify` calls in `simd/portable/sample.rs` | Left out; their comments are kept | They are identities that only libcrux's secret-independence tooling reads. |
| `hash_functions::portable` on libcrux-sha3's incremental Keccak, with the free helpers that its trait impls call (`init_absorb_final_shake256` and the like) | The same types and methods, with the helpers' bodies in them (`Shake128X4::init_absorb`, `squeeze_first_five_blocks`, `squeeze_next_block`; `Shake256::shake256`, `init_absorb_final`, `squeeze_first_block`, `squeeze_next_block`; `Shake256X4`; `Shake256Xof::init`, `absorb`, `absorb_final`, `squeeze`) on rattle-sha3's `KeccakState` | rattle-sha3 is the SHA-3 that Rattle code can call. Its `append` absorbs and `extract(out, false)` squeezes the next bytes, so five blocks and then one block at a time are the same bytes as libcrux's. A `const` output length is a slice's length. |
| `DomainSeparationContext { context, pre_hash_oid }` | `DomainSeparationContext { context, ghost short }`, `#[derive(Drop)]` | No pre-hash OID (HashML-DSA is not ported). Without `Drop`, Rattle refuses to let a value of it go out of scope. The ghost field states the length bound that `new` checks, so `derive_message_representative` may write `context.len() as u8`. With no OID, the domain-separator byte that libcrux writes as `pre_hash_oid().is_some() as u8` is the constant 0. |
| `VerificationError`, `SigningError` with `derive(Debug)` | `derive(Clone, Copy, PartialEq)` | No `Debug` formatting; callers compare them. |
| Key and signature wrappers (`MLDSASigningKey`, `MLDSASignature`, `MLDSA65KeyPair`…), with `tls_codec` and `zero()` | Byte arrays of the set's sizes, `[u8; SIGNING_KEY_SIZE]` and the like | The requested API. |
| `ml_dsa_65::generate_key_pair(randomness) -> MLDSA65KeyPair`, `generate_key_pair_mut(randomness, &mut sk, &mut vk)` | `generate_key_pair(randomness, &mut sk, &mut vk)`: libcrux's `generate_key_pair_mut` | The caller owns the arrays. |
| `sign(…) -> Result<MLDSASignature, _>`, which starts from `MLDSASignature::zero()`; `sign_mut(…, &mut signature)`, which writes into the caller's array as it is | `sign(sk, message, context, randomness, &mut signature)`: zeros the array, then calls `ml_dsa_generic::sign_mut` | The hint encoder writes only the indices it uses, and the rest of the hint section must be zero. libcrux's `sign` gets that from its zeroed signature; its `sign_mut` doesn't, so with an array that isn't all zeros it can produce a signature that fails to verify. Clearing first gives `sign`'s behaviour on the caller's array. |
| — | `sign_from_seed(seed, message, context, randomness, &mut signature)` | New: expands the 32-byte seed as `generate_key_pair` does, and signs with that signing key (FIPS 204's seed form of the private key). |
| `sign_internal` decodes s1 and s2 with `encoding::error::deserialize_to_vector_then_ntt`, and signs with whatever they decode to | `deserialize_secret_vectors_then_ntt` decodes them (`encoding::error::deserialize_to_vector`, libcrux's function without the NTT), checks them (`secret_vectors_in_range`), then applies the NTT (`ntt::ntt_vector`); if the check fails, signing returns the new `SigningError::InvalidSigningKey` | The key policy below: a stricter policy than libcrux's and than FIPS 204 requires. |
| `matrix.rs`, `polynomial::barrett_reduce` and the generic layers state no bounds (hax proofs `lax` or admitted) | Contracts on every function, proved (below) | The bounds that the code's arithmetic and indexing need. |

## The key policy: s1 and s2 in [-η, η]

`sign` refuses an expanded signing key whose s1 or s2 holds a coefficient outside [-η, η],
with `SigningError::InvalidSigningKey`, and never panics on one. This narrows the keys it
accepts beyond FIPS 204, which doesn't require a signer to check its key, and beyond libcrux,
which signs with whatever the key decodes to. It is what Wycheproof's `InvalidPrivateKey`
signing tests expect.

skDecode (FIPS 204, Algorithm 25) reads each coefficient of s1 and s2 with BitUnpack as η − f,
for a field f of bitlen(2η) bits: 3 bits for η = 2 and 4 for η = 4. So a malformed key can give
values from η − 7 or η − 15 up to η, and only the negative end can be out of range. t0 needs
no check: its 13-bit fields give 2^12 − f, which covers exactly [−(2^12 − 1), 2^12], the range
of a well-formed t0.

The check runs between decoding and the NTT, on the vectors that signing then uses:
`secret_vectors_in_range(eta, s1, s2)` is proved to return true exactly when every coefficient
of s1 and of s2 is in [-η, η] (`specs.polys_ranged`; one `ensures` for each direction). That
`sign_internal` returns `InvalidSigningKey` when it returns false, and only then, is in no
contract: neither `deserialize_secret_vectors_then_ntt`'s, which states only the bounds of its
outputs, nor `sign_internal`'s, `sign_mut`'s or the public `sign`'s, which have no functional
postcondition. It is read in the code (one `if` on the result) and tested: `tests/vectors.py`
builds keys from an ACVP key with the first coefficient of s1, or of s2, set to η and to −η
(signed) and to −η − 1 and the lowest value the encoding allows (refused, with the driver
reporting `InvalidSigningKey`). The check is libcrux's own norm check (`vector_infinity_norm_exceeds`, with bound
η + 1): it reads every coefficient of a key in range, and can stop early only at a polynomial
out of range, so its timing says only whether, and roughly where, a key is malformed.
`sign_from_seed` makes its key from the seed, so that key always passes.

## Not ported

- ML-DSA-44 (`ml_dsa_44.rs`), and the branches only it takes (above).
- HashML-DSA: `sign_pre_hashed*`, `verify_pre_hashed*`, the `PreHash` trait and SHAKE128
  pre-hashing, the OID, and `ml_dsa_generic::sign_pre_hashed_mut`.
- The internal interface as public API: libcrux exports `sign_internal` and `verify_internal`
  (ML-DSA.Sign_internal and Verify_internal on a caller's M′). Here `sign_internal` and
  `verify_internal` are crate-private, and are called only by `sign_mut` and `verify` with a
  domain-separation context. External μ is not supported.
- `ml_dsa_generic::sign`, which returns a signature value; the API's `sign` takes its place.
- The AVX2 and NEON backends, the backend multiplexing, and `simd/tests.rs`.
- libcrux's in-source tests (`test_*`, `from_i32_array_test`), `sample_ring_element_uniform`
  (used only by tests), `helper.rs` and `utils.rs`.
- `specs.rs` and `simd/traits/specs.rs`: hax's specification functions. `mldsa/specs/Lib.antt`
  states what this port's contracts need (below).
- The constants of `constants.rs` for ML-DSA-44 and γ2 = 95,232, and its size functions
  (`signing_key_size` and the like): the sizes are fields of `ParameterSet`.

## Unchanged

The algorithms and their order: the unrolled NTT and inverse NTT with libcrux's ζ constants and
layer structure; Montgomery and Barrett reduction; Power2Round, Decompose (the γ2 = 261,888
arm), MakeHint and UseHint; the bit packings of t0, t1, η, γ1, w1 and the signature, with their
hint checks; RejNTTPoly four at a time, RejBoundedPoly four at a time, ExpandMask four at a time
and then one at a time, and SampleInBall's inside-out shuffle; the seeds, domain separators and
SHAKE calls of key generation, signing and verification; the signing loop, with its 814
attempts (`REJECTION_SAMPLE_BOUND_SIGN`, FIPS 204 Appendix C) and its `Option` results; and
the comments, including libcrux's notes on what may leak.

## Contracts and proofs

The crate is `#![total]`: no panic, every index in bounds, no overflow, and every loop ends,
except as noted next. libcrux's hax annotations and `debug_assert!`s were the source of the
contracts, which are bounds rather than functional equations:

- Each coefficient bound that hax states for the portable arithmetic, NTT, inverse NTT,
  sampling and encodings is a `requires` or `ensures` here: `NTT_BASE_BOUND + k * FIELD_MAX`
  after k NTT layers (`specs.ntt_bound`), the inverse NTT's 2^k * FIELD_MAX per layer and
  4,211,178 at the end, Montgomery reduction's two bounds (`specs.mont_of`, which also gives
  hax's general form), and the ranges of Power2Round (t0 in [-4095, 4096], t1 in [0, 1023]),
  Decompose (|r0| ≤ γ2, r1 in [0, 15]), the hints (0 or 1) and the decoders.
- Some are tighter than hax's, where the code needs it: Barrett reduction is stated exactly
  (`specs.barrett`), which shows that t1 · 2^13 reduces to within 4,190,208, so the NTT of t1
  may start; `add_vectors` and `subtract_vectors` take the bounds of their operands as ghost
  parameters, and each caller gives them.
- Where libcrux's hax proofs are `lax` or admitted (`matrix.rs`, `polynomial::barrett_reduce`)
  and where it has no hax proof at all (sampling, encoding of keys and signatures,
  `ml_dsa_generic.rs`), the contracts give the bounds that each call needs, and they are
  proved: for example that A·ŝ1 + s2 is within 4,211,182, that every product fits Montgomery
  multiplication's input, and that a found signature's z is within (−γ1, γ1] and its hint has
  at most ω ones, which keeps the encoder's writes in the hint section.
- hax's functional postconditions (the `Spec.MLDSA` equations for decompose, the hints, the
  NTT and the encodings) are not ported as such. Instead, the arithmetic, rounding, hint,
  norm-check and encoding kernels have functional contracts against this repository's FIPS 204
  twin, listed in [PROOFS.md](PROOFS.md). So do the NTT, its inverse and both public
  verification functions. MakeHint is tested only.
- `ml_dsa_generic.rt` states the bounds that its later steps rely on with `prove!` (for
  example `prove! { specs.polys_bounded 4211178 (take p.columns_in_a challenge_times_s1) }`),
  which are proof annotations and compile to nothing.

### What is `#[partial]`, and why

All three samplers terminate. RejNTTPoly and RejBoundedPoly decrease
the sum of `specs.rej_measure` or `specs.eta_measure` over four independent
streams. For each unfinished stream the measure counts units remaining plus
one for stopping at the bound. A finished stream contributes zero.
SampleInBall decreases `specs.sib_measure` on the remaining positions and
rejections. Key generation and verification are total at the generic and
public entry points.

Only `ml_dsa_generic::sign_internal`, `sign_mut` and the public `sign` and
`sign_from_seed` of both sets remain `#[partial]` and `#[never_panics]`.

Signing's own rejection loop is bounded: libcrux stops it after 814 attempts and returns
`RejectionSamplingError` (FIPS 204, Appendix C, puts the probability of that at most 2^-256,
under its analysis's assumptions). The loop invariant proves the attempt counter at most 814 and
the mask's domain separator at most 7 per attempt, but has no termination measure: a loop in a
`#[partial]` function needs none (`sign_internal` is one). So the loop ends with a signature or
`RejectionSamplingError`; that signing terminates is not proved. Everything else in the crate is
total.

## Constant time

Rattle makes no claim about timing, and neither does this port: nothing here shows that any
operation's timing is independent of secret data, at the source or in machine code. The port
follows libcrux's code on secret data. One change adds a branch on secret data, the key
policy's check (below). The changes to instruction shape are:

- `& 0xFF` before a truncating `as u8` (encodings and domain separators): one AND that the
  truncation already implies, on the same value. Whether it survives into the executable is up
  to Rattle's own code generator; nobody has looked.
- `cast_unsigned` and `cast_signed` in `montgomery_reduce_element`: the same reinterpretations
  as Rust's `as`.
- The `match`es on γ1, γ2 and the commitment size are gone (above): branches on public
  parameters, not on data.
- The parameter set's values are run-time fields rather than constants, and arrays have
  ML-DSA-87's sizes: loop bounds and slice ends are public parameters, and the same operations
  run on the same data.
- Index loops in place of iterators, a `while` in place of `step_by`, and one assignment per
  place in place of a pair: the same operations, with indices that depend only on public loop
  counters.
- `from_le_bytes` of eight indexed bytes in `sample_challenge_ring_element`: the same load of
  public data (the challenge seed c̃ is part of the signature).
- `sign` and `sign_from_seed` clear the signature array before signing: stores of zeros.
- The key policy's check of s1 and s2 (above), on secret data: a norm check that reads every
  coefficient of a valid key but can stop at the first polynomial out of range, and a branch on
  whether the key is valid, whose result `sign` returns anyway. The NTT of s1 and s2 now runs after both are decoded rather than
  interleaved with the decoding.
- SHAKE is rattle-sha3's Keccak rather than libcrux-sha3's: a fixed sequence of operations per
  block, with no branch or index on the state.

Timing that libcrux accepts, and that this port keeps:

- Signing's rejection loop: the number of attempts, and which norm check rejected an attempt.
  libcrux's comments argue that revealing these is safe, citing §5.5 of the Dilithium round-3
  specification and its qualifications; FIPS 204 itself doesn't make that argument.
- The rejection samplers' running time depends on SHAKE's output: public for the matrix A, and
  for s1 and s2 only through how many bytes RejBoundedPoly consumes.
- `compute_one_hint` evaluates `(low > gamma2) || (low < -gamma2) || (low == -gamma2 && high !=
  0)` with short-circuit branches; libcrux's portable code does the same. Its result becomes
  part of the signature when the attempt succeeds.
- `infinity_norm_exceeds` accumulates its result without an early exit, as in libcrux.
- Verification works on public data and may branch on it (`use_one_hint`, the hint decoder,
  the final comparison of commitment hashes).

Not done: reading the optimized driver's machine code for secret-dependent branches, or a
mechanical secret-tracking check of the executable.
