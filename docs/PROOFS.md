# Key generation, verification and signing contracts against the FIPS 204 twin

`mldsa/` is proved safe ([PORTING.md](PORTING.md)): no panic, every index in bounds, no overflow,
and termination of every call. The key generation, signing and verification functions,
arithmetic, rounding and hint, norm-check and encoding kernels, coefficientwise
arithmetic on polynomials, the encodings of both keys and signatures and the decoding of s₁ and
s₂ have functional contracts that cite the
FIPS 204 twin, `fips204/specs/Fips204.antt` (imported in each `.rt` file
as `fips`), as rattle-mlkem's kernels cite the FIPS 203 twin. Each is proved for every input that
its `requires` admits, and the build checks every proof; nothing here is `proved = False`,
`unproved` or an axiom, and no step limit is raised. The proofs are in `mldsa/proofs/`, and the
`specs.X` names in `mldsa/specs/Lib.antt` (those that only invariants use, such as `units_bytes`,
`hint_after_row` and `hint_unpack_row`, need not be trusted).

## How the code's values are read as the twin's

The code holds a coefficient as an `i32`, which a contract sees as an integer (ℤ), sometimes
negative (r₀, t₀, z, s₁, s₂ are centred). The twin holds an element of ℤ_q as a natural number
read mod q, and an integer that FIPS 204 casts into ℤ_q as its residue (−1 is q − 1; the twin's
Conventions and [SPEC-REVIEW.md](SPEC-REVIEW.md), departure 2). The contracts join the two with:

| Definition (`specs.`) | Meaning |
|---|---|
| `zq v` | The residue of the integer v mod q, in [0, q): `modulo v 8380417`. |
| `MONT_R_INV` | 8,265,825 = 2⁻³² in ℤ_q: 2³² · 8265825 = 4236238847 · q + 1. Montgomery reduction divides by R = 2³², which in ℤ_q is multiplication by it. |
| `power2rounded t t0 t1` | t1 is r₁ of the twin's Power2Round(`zq t`), and `zq t0` is its r₀ (t0's range, already ensured, then fixes t0). |
| `decomposed p r r0 r1` | The same for Decompose(`zq r`) with parameter set p. |
| `norm_below b xs` | Every coefficient's residue w has \|w mod± q\| < b, by the twin's `abs_q`: ‖·‖∞ < b. |
| `unit_bits c xs`, `unit_bitpack c b xs` | A SIMD unit's eight coefficients as SimpleBitPack (Algorithm 16) or BitPack (Algorithm 17) lay them out: IntegerToBits(w_i, c) one after another, with w_i the residue, or b − w_i in ℤ_q (the twin's `sub_q b`). Both are `unit_bits_of f c xs` for the value f written. |
| `poly p` | A polynomial as the twin holds it: `map zq` of its 256 coefficients, in order (`flatten` of its 32 units). |

A SIMD unit is 8 coefficients, a polynomial 32 units. Contracts on a unit cite the twin's
algorithms restricted to those 8 coefficients (its bit string, or the first 8 values that the
twin's `BitUnpack_i` reads); contracts on a polynomial cite the twin's functions themselves.

## What is proved

### Modular arithmetic (`src/simd/portable/arithmetic.rt`)

| Function | Contract (added to the bounds it already ensured) | In FIPS 204 terms |
|---|---|---|
| `montgomery_reduce_element(value)` | `ensures residue { specs.zq result ≡ fips.mul_q (specs.zq value) specs.MONT_R_INV }` | value · 2⁻³² in ℤ_q |
| `montgomery_multiply_fe_by_fer(fe, fer)` | `ensures residue { specs.zq result ≡ fips.mul_q (fips.mul_q (specs.zq fe) (specs.zq fer)) specs.MONT_R_INV }` | fe · fer · 2⁻³² |
| `montgomery_multiply_by_constant(u, c)`, `montgomery_multiply(lhs, rhs)` | for each coefficient a (and c, or b) and its new value: `specs.zq b ≡ fips.mul_q (fips.mul_q (specs.zq a) (specs.zq c)) specs.MONT_R_INV` | coefficientwise a · c · 2⁻³² |
| `barrett_reduce_element(fe)`, `barrett_reduce_simd_unit` | `ensures residue { specs.zq result ≡ specs.zq fe }` (and per coefficient) | the same element of ℤ_q (its exact value was already stated) |
| `add`, `subtract` | per coefficient: `specs.zq c ≡ fips.add_q (specs.zq a) (specs.zq b)` (`sub_q`) | a + b, a − b in ℤ_q (the integer sums were already exact) |
| `shift_left_then_reduce` | per coefficient: `specs.zq b ≡ fips.mul_q (specs.zq a) (2 ^ fips.d)` | t₁ · 2^d in ℤ_q |

The residue of an integer product is the product of the residues (`zq-mul`, from Rattle's
`modulo-mul`). The results keep the bounds that the contracts already gave, so they need not be reduced:
a residue clause says which element of ℤ_q a result stands for.

How: the default tactic proves `montgomery_reduce_element`'s residue from its body (that
value − k · q is divisible by 2³², with k ≡ value · q⁻¹ mod 2³², is linear arithmetic with
division by constants), and Barrett's, add's and subtract's; the loops carry the relation in their
invariants (`proofs/Invariants.antt`).

### Arithmetic on polynomials, in T_q

```
PolynomialRingElement::add(self, rhs)
    ensures twin { specs.poly self.new ≡ fips.AddNTT (specs.poly self.old) (specs.poly rhs.now) }
PolynomialRingElement::subtract(self, rhs)
    ensures twin { specs.poly self.new ≡ fips.zip_with fips.sub_q (specs.poly self.old) (specs.poly rhs.now) }
ntt::ntt_multiply_montgomery(lhs, rhs)
    ensures twin { specs.poly lhs.new ≡ map (λ x. fips.mul_q x specs.MONT_R_INV) (fips.MultiplyNTT (specs.poly lhs.old) (specs.poly rhs.now)) }
```

AddNTT (Algorithm 44), coefficientwise subtraction (the twin's `vec_sub` of one polynomial), and
MultiplyNTT (Algorithm 45) times 2⁻³², the Montgomery factor. On vectors, `matrix::add_vectors`
and `matrix::subtract_vectors` are the twin's `vec_add` and `vec_sub` (as AddVectorNTT, Algorithm
46) of their first `dimension` polynomials:

```
ensures twin { map specs.poly (take dimension lhs.new) ≡ fips.vec_add dimension (map specs.poly lhs.old) (map specs.poly rhs.now) }
```

(and `fips.vec_sub` for `subtract_vectors`); their loops' invariants say that each polynomial
before i is the sum (difference) of the old one and rhs's, and the rest unchanged
(`changed_below-step`). How (`proofs/Compose.antt`):
`lift-units` turns a relation between the coefficients of each SIMD unit into one between the
polynomials' coefficient lists; `unit-add`, `unit-sub` and `unit-pointwise` give it per unit from
the units' contracts (`modulo-add`, `modulo-sub`). Whether the operands are in the NTT domain is
the callers' business: these say what the code computes on the coefficients it is given.

### Rounding and hints (`src/simd/portable/arithmetic.rt`)

```
fn power2round_element(t) -> (t0, t1)
    ensures twin { specs.power2rounded t result.0 result.1 }
fn decompose_element(gamma2, r) -> (r0, r1)
    ensures twin { (p : fips.ParameterSet) → fips.γ₂ p ≡ 261888 → specs.decomposed p r result.0 result.1 }
fn use_one_hint(gamma2, r, hint) -> i32
    ensures twin { (p : fips.ParameterSet) (h : ℕ) → fips.γ₂ p ≡ 261888 → hint ≡ pos h
                   → result ≡ pos (fips.UseHint p h (specs.zq r)) }
```

and the same per coefficient for the SIMD-unit functions `power2round`, `decompose` and
`use_hint`. Power2Round (Algorithm 35): t1 is r₁ and t0 is r₀ of the input's residue, for every
input within q − 1. Decompose (Algorithm 36) and UseHint (Algorithm 40): for every parameter set
whose γ₂ is (q − 1)/32, which are ML-DSA-65 and ML-DSA-87, the code's (r0, r1) is the twin's
(r₀, r₁), including the corner case r⁺ − r₀ = q − 1, and its hint result is UseHint's.

How (`proofs/Twin.antt`, `Arithmetic.antt`): the tactic proves Power2Round from the body.
Decompose's quotient ⌊(⌈r/128⌉ · 1025 + 2²¹)/2²²⌋ is ⌊(r + 261887)/523776⌋ for r < q (the existing
`decompose-approx`); `decompose-low` and `decompose-top` show that this quotient, with `& 15` and
the conditional subtraction of q, gives the twin's Decompose below 16 and at its corner case 16.
`decompose-γ` and `usehint-γ` reduce any p with γ₂ p = 261,888 to ML-DSA-65, and `and15-mod` reads
`(r1 ± 1) & 15` as the twin's mod 16.

### Norm checks

```
fn infinity_norm_exceeds(simd_unit, bound) -> bool            // src/simd/portable/arithmetic.rt
    ensures exact { specs.ranged (pos 1 -ℤ bound) (bound -ℤ pos 1) simd_unit.now.values → result ≡ false }
    ensures twin { (b : ℕ) → bound ≡ pos b → specs.bounded 4190208 simd_unit.now.values
                   → ((result ≡ false) ↔ specs.norm_below b simd_unit.now.values) }
```

With the existing `result ≡ false → ranged …`, the unit's check returns false exactly when every
coefficient is in (−bound, bound), and, for coefficients within (q − 1)/2, exactly when FIPS 204's
‖w‖∞ < bound by the twin's `abs_q`. `PolynomialRingElement::infinity_norm_exceeds` and
`vector_infinity_norm_exceeds` gain the same `exact` clause, so the polynomial's and the vector's
checks are exact too (signing's ‖z‖∞, ‖r₀‖∞ and ‖ct₀‖∞ checks and verification's ‖z‖∞ check).

The unit's `twin` clause needs every coefficient within ±4,190,208, (q − 1)/2.
The vector's `twin` clause permits a larger interval for a smaller threshold.
For 0 < b ≤ (q − 1)/2 and every coefficient x in [−(q − b), q − b], the
measured result is exactly `leb b (vec_norm (map poly vector))`. In this
interval, |x| < b is equivalent to |x mod± q| < b. In particular at |x| = q − b
both comparisons fail. `abs_q-wide` proves that fact, and `norm-wide` lifts
it to vectors using the existing proof of `vec_norm-lt`.

The signer's ranges ±4,735,466 for z, ±4,473,066 for w₀ − cs₂ and ±4,211,178
for ct₀ all fit, since no threshold exceeds 524,288. The
[signing proof](#signing-from-a-key-or-seed) shows that the second test
gives the same answer on the twin's LowBits(w − cs₂).

```
fn secret_vectors_in_range(eta, s1, s2) -> bool                // src/ml_dsa_generic.rt
    ensures exact { specs.polys_ranged (neg_ℤ (pos (specs.eta_value eta))) (pos (specs.eta_value eta)) s1.now
                      × specs.polys_ranged (neg_ℤ (pos (specs.eta_value eta))) (pos (specs.eta_value eta)) s2.now
                    → result ≡ true }
```

The key policy's check. With its existing `result ≡ true → …`, it returns true exactly when
every decoded coefficient of s1 and s2 is in [-η, η]. Proved by the default tactic from the
vector check's `exact` clause, with bound η + 1. The signing policy proof below connects
this check to both public `sign` functions.

### Encodings of a SIMD unit (`src/simd/portable/encoding/`)

| Function | Contract | FIPS 204 |
|---|---|---|
| `commitment::serialize` (4 bytes) | `serialized.new ≡ fips.BitsToBytes (specs.unit_bits 4 simd_unit.now.values)` | SimpleBitPack, b = 15 (w1Encode) |
| `t1::serialize` (10 bytes) | `specs.ranged (pos 0) (pos 1023) values → serialized.new ≡ fips.BitsToBytes (specs.unit_bits 10 values)` | SimpleBitPack, b = 2¹⁰ − 1 |
| `t1::deserialize` | `map specs.zq simd_unit.new.values ≡ fips.SimpleBitUnpack_i 8 10 (fips.BytesToBits serialized.now)` | SimpleBitUnpack |
| `t0::serialize` (13 bytes) | `serialized.new ≡ fips.BitsToBytes (specs.unit_bitpack 13 4096 values)` | BitPack(·, 2¹² − 1, 2¹²) |
| `t0::deserialize` | `map specs.zq simd_unit.new.values ≡ fips.BitUnpack_i 8 4096 13 (fips.BytesToBits serialized.now)` | BitUnpack |
| `error::serialize_when_eta_is_2`, `_4` and `serialize` for each η | `serialized.new ≡ fips.BitsToBytes (specs.unit_bitpack 3 2 values)` (η = 2), `(… 4 4 …)` (η = 4) | BitPack(·, η, η) |
| `error::deserialize_when_eta_is_2`, `_4` and `deserialize` for each η | `map specs.zq …new.values ≡ fips.BitUnpack_i 8 2 3 (fips.BytesToBits serialized.now)` (η = 2), `(… 8 4 4 …)` (η = 4) | BitUnpack(·, η, η) |
| `gamma1::serialize` (20 bytes) | `serialized.new ≡ fips.BitsToBytes (specs.unit_bitpack 20 524288 values)` | BitPack(·, γ₁ − 1, γ₁), γ₁ = 2¹⁹ |
| `gamma1::deserialize` | `map specs.zq …new.values ≡ fips.BitUnpack_i 8 524288 20 (fips.BytesToBits serialized.now)` | BitUnpack(·, γ₁ − 1, γ₁) |

In the table, `values` is `simd_unit.now.values`, and `…new.values` the decoded unit's. The
decoders' contracts hold for every input; the encoders' under the ranges that their `requires`
(or, for t1, the clause's premise) give.

How (`proofs/Bits.antt`, `UnitCodec.antt`): the twin's bit strings are read as numbers.
`itb-append` shows IntegerToBits(x, c) ‖ IntegerToBits(y, m) = IntegerToBits(x + 2^c · y, c + m)
for x < 2^c, so a unit's bits are IntegerToBits of one number N (`unit_bits-num`), and
`BitsToBytes-itb` shows BitsToBytes(IntegerToBits(N, 8n)) = IntegerToBytes(N, n). The code's
bytes (shifts, masks and ORs of disjoint bit fields, `or-disjoint`) are then N's bytes, by linear
arithmetic with division by constants; each encoder has a lemma (`t0-bytes`, `t1-bytes`,
`eta2-bytes`, `eta4-bytes`, `g1-bytes`) stated with the code's own byte expressions. For the
decoders, BytesToBits of the input is IntegerToBits of its number (`BytesToBits-num`), BitUnpack_i
of that reads N's c-bit fields (`BitUnpack-itb`, `take-itb`, `drop-itb`), and BitsToInteger of
IntegerToBits(x, c) is x mod 2^c (`bti3` … `bti20`, from `bit-at`). The loops (t1, γ₁, η = 4)
carry, in their invariants, which bytes or coefficients each finished step wrote.

### Encodings of a polynomial (`src/encoding/`)

```
encoding::commitment::serialize(re, serialized)
    ensures twin { serialized.new ≡ fips.SimpleBitPack (specs.poly re.now) 15 }
encoding::t1::serialize(re, serialized)
    ensures twin { specs.units_ranged (pos 0) (pos 1023) re.now.simd_units → serialized.new ≡ fips.SimpleBitPack (specs.poly re.now) 1023 }
encoding::t1::deserialize(serialized, output)
    ensures twin { specs.poly output.new ≡ fips.SimpleBitUnpack serialized.now 1023 }
encoding::t0::serialize(re, serialized)
    ensures twin { serialized.new ≡ fips.BitPack (specs.poly re.now) 4095 4096 }
encoding::t0::deserialize(serialized, output)
    ensures twin { specs.poly output.new ≡ fips.BitUnpack serialized.now 4095 4096 }
encoding::gamma1::serialize(re, serialized, gamma1_exponent)       // gamma1_exponent = 19
    ensures twin { serialized.new ≡ fips.BitPack (specs.poly re.now) 524287 524288 }
encoding::gamma1::deserialize(gamma1_exponent, serialized, output)
    ensures twin { specs.poly output.new ≡ fips.BitUnpack serialized.now 524287 524288 }
encoding::error::serialize(eta, re, serialized)
    ensures twin2 { eta ≡ types.constants-Eta.Two → serialized.new ≡ fips.BitPack (specs.poly re.now) 2 2 }
    ensures twin4 { eta ≡ types.constants-Eta.Four → serialized.new ≡ fips.BitPack (specs.poly re.now) 4 4 }
encoding::error::deserialize(eta, serialized, output)
    ensures twin2 { eta ≡ types.constants-Eta.Two → specs.poly output.new ≡ fips.BitUnpack serialized.now 2 2 }
    ensures twin4 { eta ≡ types.constants-Eta.Four → specs.poly output.new ≡ fips.BitUnpack serialized.now 4 4 }
```

These are FIPS 204's SimpleBitPack, BitPack and their unpackings of whole polynomials: t1's
packing for pkEncode, t0's and s₁'s and s₂'s for skEncode, z's for sigEncode, and w₁'s for w1Encode.

How (`proofs/Compose.antt`, `PolyCodec.antt`): SimpleBitPack and BitPack of 256 coefficients are
the encodings of the 32 units one after another (`SimpleBitPack-units`, `BitPack-units`), since
each unit's bit string is a whole number of bytes (`BitsToBytes-append`); of_fn over the
coefficients is a map over them (`of_fn-entries`). Each loop's invariant says that the bytes before
unit i are the units' encodings so far (`units_bytes`), and `lend-step` follows one write through
`&mut S[i·C..(i + 1)·C]` (Rattle's `LendsBetween`). Decoding is the same in reverse:
`units-decode` shows that the unpacking of a polynomial is its units' unpackings
(`sbu-append`, `bu-append`, `BytesToBits-append`), and each loop's invariant says which bytes each
unit decoded so far came from.

### Vectors and keys (`src/encoding/`)

```
commitment::serialize_vector(128, w1, s)
    ensures twin { (p : fips.ParameterSet) → fips.γ₂ p ≡ 261888 → fips.k p ≡ length vector.now
                   → take (128 * length vector.now) serialized.new ≡ fips.w1Encode p (map specs.poly vector.now) }
verification_key::generate_serialized(ρ, t1, pk)
    ensures twin { specs.polys_ranged (pos 0) (pos 1023) t1.now → (p : fips.ParameterSet) → fips.k p ≡ length t1.now
                   → verification_key_serialized.new ≡ fips.pkEncode p seed.now (map specs.poly t1.now) }
verification_key::deserialize(k, size, s, t1)
    ensures twin { (p : fips.ParameterSet) (pk : List ℕ) → fips.k p ≡ rows_in_a → serialized.now ≡ drop 32 pk
                   → map specs.poly t1.new ≡ (fips.pkDecode p pk).1 }
error::deserialize_to_vector(eta, ring_element_size, serialized, ring_elements)
    ensures twin2 { eta ≡ types.constants-Eta.Two
                    → map specs.poly (take (length serialized.now / ring_element_size) ring_elements.new)
                      ≡ of_fn (length serialized.now / ring_element_size)
                          (λ i. fips.BitUnpack (fips.slice serialized.now (ring_element_size * i) ring_element_size) 2 2) }
    ensures twin4 { (the same for Eta.Four, with BitUnpack … 4 4) }
signature::serialize(commitment_hash, signer_response, hint, …, signature)
    ensures twin { (p : fips.ParameterSet) → fips.ℓ p ≡ columns_in_a → fips.k p ≡ rows_in_a → fips.ω p ≡ max_ones_in_hint
                   → fips.γ₁ p ≡ 524288
                   → drop (commitment_hash_size + columns_in_a * 640) signature.old ≡ replicate (max_ones_in_hint + rows_in_a) 0
                   → signature.new ≡ fips.sigEncode p commitment_hash.now (map specs.poly (take columns_in_a signer_response.now))
                       (map (map specs.zq) (take rows_in_a hint.now)) }
signature::deserialize(…, serialized, out_commitment_hash, out_signer_response, out_hint) -> Result
    ensures twin { (p : fips.ParameterSet) → fips.ℓ p ≡ columns_in_a → fips.λ_ p / 4 ≡ commitment_hash_size → fips.γ₁ p ≡ 524288
                   → (take commitment_hash_size out_commitment_hash.new ≡ (fips.sigDecode p serialized.now).0)
                     × (map specs.poly out_signer_response.new ≡ (fips.sigDecode p serialized.now).1) }
    ensures hint { (p : fips.ParameterSet) → fips.ℓ p ≡ columns_in_a → fips.k p ≡ rows_in_a → fips.ω p ≡ max_ones_in_hint
                   → fips.λ_ p / 4 ≡ commitment_hash_size → fips.γ₁ p ≡ 524288
                   → map (map specs.zq) out_hint.old ≡ replicate rows_in_a (replicate 256 0)
                   → elim result [
                       Ok _ ↦ (fips.sigDecode p serialized.now).2 ≡ some (map (map specs.zq) out_hint.new)
                     | Err _ ↦ (fips.sigDecode p serialized.now).2 ≡ none ] }
signature::set_hint(out_hint, i, j)
    ensures exact { out_hint.new ≡ set out_hint.old i (set (get_or out_hint.old i []) j (pos 1)) }
```

In FIPS 204's terms:

- s₁'s and s₂'s decoding, as skDecode (Algorithm 25) reads them: of_fn over their polynomials of
  BitUnpack(·, η, η);
- w1Encode (Algorithm 28) of the commitment;
- pkEncode (Algorithm 22) of the public key, and pkDecode's t₁ (Algorithm 23) from the bytes
  after ρ;
- the whole of sigEncode (Algorithm 26), its hint section HintBitPack (Algorithm 20) included. The
  clause assumes that the hint section is zeros on entry, as HintBitPack starts from 0^(ω + k) and
  writes only the positions that it uses. The public signing contracts discharge
  that premise for both sets. The caller's initial buffer can contain any bytes.
- sigDecode (Algorithm 27): c̃ and z, whether or not the hint then decodes; and the hint itself.
  The decoder returns `Ok` exactly when the twin's HintBitUnpack (Algorithm 21) gives a hint, which
  is then the one decoded, and `MalformedHintError` exactly when it gives ⊥: FIPS 204's refusals
  of a count that decreases or exceeds ω, of indices that do not increase within a row, and of
  non-zero padding. The `hint` clause assumes that the hint array is zeros on entry, as
  HintBitUnpack starts from zeros. The proof of `verify_internal` discharges this premise
  with `zero-hints`.

How: `lend-step-g` and `lend-step-a` (as `lend-step`, a polynomial at a time, and after ρ for
pkEncode), `map-indices` and `of_fn-map` (of_fn over a vector's indices is a map over it), and,
for pkDecode, that the twin's `slice pk (32 + 320 i) 320` is the code's
`serialized[320 i..320 (i + 1)]` when `serialized = pk[32..]`. For HintBitPack
(`proofs/SigCodec.antt`), the loops' invariants say that what is left of the twin's recursion
(`HintBitPack_i`, and `hint_after_row` inside a row), run from the code's Index and hint section,
gives the twin's HintBitPack: each step of the code is one step of the twin's (`hint-step-0`,
`hint-step-1`, `hint-row-done`), and a write at `offset + x` of the signature is a write at x of
its hint section (`drop-set`) that leaves what is before it (`take-set-hi`). HintBitUnpack
(`proofs/HintCodec.antt`) is proved the same way: the invariants of the decoder's three loops say
that what is left of the twin's recursion (`HintBitUnpack_i`, `hint_unpack_row` inside a row, and
`HintBitUnpack_rest`), from the code's state, gives the twin's result, and, once the code has set
`malformed_hint`, that the twin's result is ⊥; each refusal of the code is one of the twin's
(`row-refuse`, `row-bad`, `rest-bad`), and each accepted step one of its steps (`row-start`,
`row-step`, `row-done`, `rest-step`). `set_hint` gains an exact contract for this.

### Hashing, transforms, samplers and Verify's steps

Proved since the sections above (the contracts are in the `.rt` files; the proofs in
`proofs/Shake.antt`, `Hash.antt`, `NttTwin.antt`, `NttCode.antt`, `MatrixTwin.antt`,
`SampleTwin.antt`, `RejTwin.antt`, `RejCode.antt`, `HintTwin.antt`, `VerifyCode.antt`):
`Shake256::shake256` and the X4 and XOF squeezes are the twin's H and G; `ntt` is NTT and
`invert_ntt_montgomery` is NTT⁻¹ times 2^32; `compute_w_approx` is Verify's step 9;
`sample_challenge_ring_element` is SampleInBall and `matrix_flat` is ExpandA (each with the twin's
2^64 bound, PORTING.md); `arithmetic::use_hint` is UseHint per polynomial; and
`derive_message_representative` is μ = H(BytesToBits(tr) ‖ M′, 64).

### ML-DSA.Verify, Algorithms 3 and 8

For each set, the public `verify` has the contract below (shown for ML-DSA-65).
The verification key and signature have the set's fixed sizes. The message and
context are arbitrary byte slices.

```
ensures twin {
    fips.Verify fips.ML_DSA_65 verification_key.now (fips.BytesToBits message.now) signature.now context.now
        ≡ specs.verify_result result
}
```

`specs.verify_result` maps success to `some true`, `VerificationContextTooLongError`
to `none` (⊥), and each of the three other errors to `some false`. There is no
premise about the message, context length, or contents of the key or signature.
Each `parameters()` proves `specs.params_of` for its set, including the sizes and
β. The generic `verify` proves Algorithm 3 from the context constructor and the
internal verifier. For a context of at most 255 bytes it uses exactly the context
supplied. For a longer one it returns the context error.

`ml_dsa_generic::verify_internal` proves Algorithm 8 for every matching parameter
set. Its `twin` clause gives the twin's Boolean verdict and `verdict` rules out a
context-length error. Both the context-bearing case and the case where the
caller supplies M′ directly are covered. The proof in `VerifyCode.antt` and
`VerifyTwin.antt` proceeds as follows.

1. The zero-initialized hint buffer discharges the premise of `deserialize.hint`.
   `vi-none` proves the refusal. On a decoded hint, `vi-some` leaves `Verify_core`.
2. `norm-code` identifies the integer range test with the twin's strict bound
   on ‖z‖∞, using the decoder's coefficient bounds. `vc-false` handles a refusal.
3. `verify-comparison` joins the successful norm check, the transform of z
   (`cb-ntt`), the challenge, the split public key, `matrix-ExpandA`, the equation
   for `compute_w_approx`, `uh-vec`, w1Encode, μ and the two final XOF absorbs
   and squeeze. `lend-part` relates successive borrows of prefixes of the
   implementation arrays. `verify-core` gives the twin's comparison.
4. Both arrays compared have 64 bytes. `list_eq-pad` removes their common
   zero suffix (16 bytes for ML-DSA-65, empty for ML-DSA-87) and
   `list_eq-bytes_eq` gives the twin's byte equality. This proves both
   acceptance and refusal at the final comparison.

The verification functions are total. Their two rejection samplers use the
twin's 2^64 bounds. The connection of that bounded twin to the standard's
unbounded samplers remains a review claim ([SPEC-REVIEW.md](SPEC-REVIEW.md)).

## Key generation

Both public `generate_key_pair` contracts equate the pair of output buffers
`(verification_key.new, signing_key.new)` with `KeyGen_internal` of the same
32-byte ξ and the corresponding ML-DSA-65 or ML-DSA-87 parameter set. The
contract is independent of the buffers' previous contents. The generic
function states this for any matching set. The caller supplies ξ.

### RejBoundedPoly and ExpandS

`EtaTwin.antt` and `EtaCode.antt` prove the connection to Algorithms 15 and
31. A byte from SHAKE256 gives two candidates, low nibble first. For η = 2,
`eta-two` proves that the multiply and shift by seven produce the reduction
modulo five for an accepted candidate. For η = 4, `eta-four` gives the
residue of the signed subtraction. The `half-yes` and `half-no` lemmas track
the sample count and the entire polynomial across a write or rejection.
The code can accept more than 256 coefficients before finishing a SIMD unit.
The twin sees the first 256, including when the low nibble completes the
polynomial and the code writes the high nibble into scratch space.

`eta-byte` combines the two half-byte decisions with a one-byte XOF squeeze.
`Sampling.antt` relates each four-byte unit to the same part of SHAKE256's
stream. Each stream has its own counter, with at most 2^62 units, exactly
the twin's 2^64 bytes. At exhaustion the twin returns the buffer so far,
including any remaining zeros. The four-stream loop decreases the sum of
`eta_measure` for the four streams. A completed stream can be squeezed again
while another still needs bytes, with no change to its result.

`add_error_domain_separator` appends the two little-endian bytes of the
counter to a 64-byte seed. Each call to `sample_four_error_ring_elements`
extends the established prefix from an aligned counter by up to four entries.
`samplex4::sample_s1_and_s2` covers the final partial group too. Its `twin`
clause gives both vectors of ExpandS (Algorithm 33), with s₂ starting at ℓ.

### Algorithm 6

`Generic.antt` proves the SHAKE256 input ξ ‖ k ‖ ℓ and the split into ρ,
ρ′ and K. The proof combines ExpandA and ExpandS with the NTT loop on s₁
and the following functional clauses.

- `compute_as1_plus_s2` gives step 5. `Matrix.antt` keeps the unread matrix
  entries intact and tracks the Montgomery factor in each partial row
  sum. The inverse transform cancels the factor before the addition of s₂.
- `power2round_vector` gives both vectors of step 6 in the twin's order,
  t₁ and t₀. `Vectors.antt` lifts the unit contract through both loops.
- The verification key encoder gives pkEncode. The signing key encoder
  `encoding::signing_key::generate_serialized` gives skEncode (Algorithm 24),
  including tr = H(pk, 64). `PolyCodec.antt` joins ρ, K and tr to the
  encodings of s₁, s₂ and t₀.

`keygen-join` then identifies both complete byte strings with the result of
the twin. Key generation is total under the twin's sampler bounds. Agreement
with the standard's unbounded loops still depends on finishing within them.

### Why a generated signing key always passes

`SignSeed.antt` proves `seed-key` for every input to KeyGen_internal. The
sampler starts with 256 zeros. Every accepted nibble writes a residue in
[−η,η], and the fuel limit leaves any unfilled coefficients at zero.
This covers both η = 2 and η = 4.

For each sampled polynomial, η minus a coefficient fits in its three- or
four-bit field. `pack-inverse` proves that Algorithms 17 and 19 recover
all 256 residues. `secret-roundtrip` identifies both complete error
vectors in skDecode(skEncode(…)), starting at byte 128 and after the
first ℓ packed polynomials respectively. The t₀ suffix is arbitrary.

Both public `generate_key_pair` functions guarantee `signing_key_ok`
through their `key` clauses. Both `sign_from_seed` functions have a
`seeded` clause excluding `InvalidSigningKey`. A context longer than
255 bytes or exhaustion of the 814 attempts can still cause refusal.

## Bugs planted to show that the contracts can fail

Each change below was made by hand, checked with `bazel run //mldsa:mldsa.dev -- --only …`, refused,
and reverted; none is in the repository. "Refuted" means that the checker printed values that
break the claim; "refused" means that a proof no longer checks (several of the encoding lemmas
state the code's own byte expressions, so a changed expression no longer fits them).

| Planted change | Result |
|---|---|
| `montgomery_reduce_element` multiplies by q⁻¹ + 2 mod 2³² | `residue` refuted (its bounds still hold) |
| `residue` restated with `MONT_R_INV + 1` | refuted, with a counterexample |
| `use_one_hint` takes `r0 >= 0` for `r0 > 0` | `twin` refuted at h = 1, r₀ = 0 (its range still holds) |
| `power2round_element` adds q − 1 to a negative input | `twin` refused (its ranges still hold) |
| `decompose_element`'s corner case subtracts q − 1 | `twin` refused (its ranges still hold) |
| `infinity_norm_exceeds` compares with `bound - 1` | the `exact` direction's invariant refused |
| `PolynomialRingElement::infinity_norm_exceeds` keeps only the last unit's result | refused |
| commitment's byte 2 with its two nibbles swapped | refused |
| t0's byte 6 from `coefficient3 >> 8` (for `>> 9`), with its byte lemma restated to match | refuted: the fields overlap at n₃ = 4096 |
| t0's decoder with `byte3 << 10` (for `<< 11`) | refused |
| η = 2's byte 1 with coefficients 3 and 4 swapped; η = 2's decoder with `byte2 >> 3` | both refused |
| η = 4's encoder with `(coefficient0 << 4) \| coefficient1` | refuted |
| t1's encoder looping `len() / 8` times (one step, not two) | refuted: bytes 5 to 9 unwritten |
| t1's decoder with `byte3 << 5` (for `<< 4`); γ₁'s decoder with `bytes[4] << 11` | both refused |
| a polynomial's t1 encoding taking the units in reverse; the commitment's always unit 0 | both refused |
| t0's polynomial decoder reading the chunks in reverse | the loop's invariant refused |
| pkEncode always encoding t1[0] | refused |
| s₁'s and s₂'s decoder writing every polynomial into ring_elements[0] | the loop's invariant refused |
| sigDecode reading every z[i] from the first 640 bytes | the loop's invariant refused |
| sigEncode writing `(j / 2) as u8` for a hint's position j | refused |
| sigDecode accepting equal consecutive hint indices (`<` for `<=`) | refuted at y[j − 1] = y[j] = 0 |
| sigDecode checking the padding only up to ω − 1 | refuted |
| `ntt_multiply_montgomery` multiplying every unit by rhs's unit 0 | the loop's invariant refused |
| `subtract_vectors` subtracting rhs[0] from every polynomial | refused |

### Verification

`tools/plant_verify.py` first checks the unchanged source, then applies each
change separately in a disposable copy. It requires the checker
to identify the expected goal or its handwritten answer in `VerifyCode.antt`.
The verification code and the standard's twin in the checkout stay unchanged.

| Change in the copy | Proof that refused it |
|---|---|
| Report a signer response error for malformed hints | `signature::deserialize`'s `refusal` clause |
| Accept a malformed hint | `verify_internal`'s `returns-in-Err-clause-twin` |
| Accept a response over the norm bound | `verify_internal`'s `returns-then-vector_infinity_norm_exceeds-clause-twin` |
| Refuse equal commitment hashes | `verify_internal`'s `returns-then-eq-clause-twin` |
| Accept different commitment hashes | `verify_internal`'s `returns-clause-twin` |
| Report a malformed hint for an overlong context | Generic `verify`'s `returns-in-Err-clause-twin` |
| State `params_of` for the other parameter set, once per set | Both `parameters` functions' `returns-clause-twin` |
| Switch the message and context arguments, once per set | Both public `verify` functions' `returns-clause-twin` |

### Key generation mutations

`tools/plant_verify.py --keygen` checks the unchanged functions first,
then changes one expression at a time in a disposable copy. The script
requires a refusal at the indicated goal or its handwritten answer.

| Change in the copy | Expected refusal |
|---|---|
| Use s₁ instead of s₂ for the final addition | `compute_as1_plus_s2` second outer loop invariant |
| State the high vector contract with the low projection | `power2round_vector` return |
| Write ρ in place of K | `signing_key::generate_serialized` first loop initialization |
| Refuse low nibble 14 for η = 2 or high nibble 8 for η = 4, separately | Each portable kernel's loop invariant |
| Shift the high counter byte by nine | `add_error_domain_separator` return |
| Give the third stream the second counter | `sample_four_error_ring_elements` return |
| Restart the final group at zero | `sample_s1_and_s2` return |
| Swap k and ℓ in the seed expansion | Generic `generate_key_pair` return |
| Give the signing key encoder ρ in place of K | Generic `generate_key_pair` return |
| Ignore the caller's seed, once per set | Both public `generate_key_pair` returns |

## Signing from a key or seed

For both parameter sets, `sign` and `sign_from_seed` carry three contracts with
no premises. The `policy` clause describes which keys and contexts the library
accepts. The `output` clause describes the encoding on success and the all-zero
buffer on every error. The `exact` clause identifies the actual bytes and the
first successful candidate. For signing from a seed, the key is the second
output of KeyGen_internal on that seed. The proof uses the same message,
context and signing randomness as the caller, including all-zero randomness.

| Outcome | What the proof establishes |
|---|---|
| `ContextTooLongError` | The context exceeds 255 bytes. Sign returns ⊥. |
| `InvalidSigningKey` | The context fits and a decoded s₁ or s₂ coefficient lies outside [−η,η]. The library refuses the key before trying a candidate. |
| `Ok` | The context and key pass. The first 814 attempts contain a success and Sign returns exactly the bytes in the signature buffer. |
| `RejectionSamplingError` | The context and key pass. All 814 attempts fail, and Sign gives the result of the remaining 2⁶⁴ − 814 attempts starting at counter 814ℓ. |

The `sign_exact` and `sign_match` predicates rule out every other outcome
for the same input and prefix. The generic `sign_internal` and `sign_mut`
clauses require the parameter correspondence and a zeroed initial buffer
for the exact output equation. The public wrappers supply both facts. In
particular, clearing the buffer ensures that any untouched hint padding
equals the zeros from sigEncode.

### Key and mask inputs

- `sign_mut` checks the context first. On a short context `sign_internal` tests
  s₁ and s₂. `error-section` identifies each slice with the corresponding
  BitUnpack input of skDecode. `error-norm` uses the decoder's bound of 11
  to identify the closed interval [−η,η] with the twin's norm test < η + 1.
  `sk-policy` joins those facts at the five key splits. The `twin` clause
  on `deserialize_secret_vectors_then_ntt` also proves both transformed
  vectors. `encoding::t0::deserialize_to_vector_then_ntt` proves the t₀
  section's BitUnpacks followed by the NTT. These vector clauses apply
  when the number of complete polynomials equals the destination length.
- `setup-loop` relates the inputs of the implementation's retry loop to
  `Sign_internal`. Its invariant tracks the NTTs of the three skDecode
  vectors, ExpandA(ρ), μ derived from tr and the domain-separated message,
  and H(K ‖ rnd ‖ μ, 64) as the mask seed. The mask transform loop identifies
  the mask of this attempt and its NTT. These are internal invariants.
- `sample_mask_vector` computes ExpandMask (Algorithm 34) for γ₁ = 2¹⁹ and
  dimension ℓ. The invariant relates the first four simultaneous SHAKE256
  outputs and each subsequent single output to the same sequence of BitUnpacks
  of H(seed ‖ IntegerToBytes(κ + i, 2), 640). The returned counter is κ + ℓ.

### The four rejection tests

`SignStep.antt` reads each mutable prefix back after its borrow.
`candidate-code` identifies w, its low and high parts, the serialized high
part, the SHAKE256 transcript for c̃ and the NTT of SampleInBall(c̃). It
uses `compute_matrix_x_mask`, `decompose_vector` and
`vector_times_ring_element` to identify the mask product, the two rounded
vectors, all three challenge products and z. `SignCandidate.antt` separates
Algorithm 7's two pairs of rejection tests into four branches. They reject
for ‖z‖∞ ≥ γ₁ − β, ‖r₀‖∞ ≥ γ₂ − β, ‖ct₀‖∞ ≥ γ₂ or more than ω ones in h.

The second check needs an arithmetic proof because the implementation
subtracts cs₂ **after** taking LowBits. Algorithm 7 takes LowBits after
subtracting cs₂. The following lemmas prove that both tests agree.

- `SignSparse.antt` proves that SampleInBall has at most τ nonzero
  coefficients, each ±1. The negacyclic product of that challenge and
  an η-bounded polynomial has coefficient magnitudes at most τη = β.
  `sample-NTT` relates the transform of this product to MultiplyNTT.
- `SignInverse.antt` proves cancellation of the eight transform layers,
  including the final inverse scaling. `SignNorm.antt` lifts the result
  to the decoded s₂ vector. `signing-product` in `SignCode.antt` then
  derives ‖cs₂‖∞ ≤ β from the key policy for every challenge seed.
- `low-test` in `SignLow.antt` proves equivalence of the two comparisons
  at γ₂ − β, including ties. When both the low-part and ct₀ tests pass,
  each signed summand has magnitude at most 261887. The final addition
  therefore gives magnitudes below 2γ₂.
- `SignHint.antt` identifies the optimized hint on these signed inputs.
  `make-hints` in `SignLow.antt` identifies every resulting bit with
  MakeHint(−ct₀, w − cs₂ + ct₀). The coefficient proof in
  `SignTwin.antt` uses `high-rounded` for the ties-down rounding rule and
  `high-unchanged` for the negative tie at high part zero. The exact count
  of binary entries determines the last branch.

### First acceptance and exhaustion

`sign_state` in `specs/Lib.antt` relates the three optional arrays and the
attempt counter to the optimized `opt_loop` and the twin's `Sign_loop`.
At the start of attempt i all three arrays are absent, and the
original 814-attempt result equals that of the remaining 814 − i attempts
starting at iℓ. `advance` in `SignLoop.antt` consumes one attempt on each
rejection. On acceptance the code sets the loop index to 814 and saves the
three arrays together. Their sigEncode equals the original result. At loop
exit `terminal` derives the signature or exhaustion from that invariant.

`sign_prefix` equates the two 814-attempt results with the stored signature
or ⊥. `finish` uses `split-sign-loop` to connect this result to Sign_internal.
A success in the prefix fixes the full answer. On exhaustion the remainder
starts at 814ℓ. Finally `sign_mut` supplies the exact domain-separated
message and connects Sign_internal to Sign.

### Signing mutations

`tools/plant_verify.py --sign` checks the following expected refusals. Each
case changes a disposable copy. The twin stays unchanged.

| Change | Expected refusal |
|---|---|
| Report exhaustion on a malformed key | `sign_internal`'s invalid-key `policy` goal |
| Report a malformed key for an overlong context | `sign_mut`'s context `policy` goal |
| Raise the response threshold by one | `candidate-code` in `SignStep.antt` |
| Swap two of the first four mask inputs | `sample_mask_vector`'s initial invariant |
| Reuse the first seed for a later polynomial | `sample_mask_vector`'s invariant step |
| Skip the NTT in `ntt_vector` or the t₀ decoder | The respective invariant steps |
| Invert the secret-vector check's result | `deserialize_secret_vectors_then_ntt`'s `twin` clause |
| Reverse the negative tie's test on h | `compute_one_hint`'s `exact` clause |
| State a strict comparison at the vector norm boundary | `vector_infinity_norm_exceeds`'s `twin` clause |
| State the retry offset as n instead of nℓ | `split-sign-loop` |
| Fill the signature with ones before signing, once per set | Both public `sign` functions' `output` clauses |
| Use the wrong matrix row or a zero challenge factor | The matrix and scalar product loop invariants |
| Substitute high for low parts or reuse unit zero | The decomposition result and inner loop |
| Reuse the first high group when making hints | The inner hint loop |
| Substitute the matrix seed for the signing seed | Initialization of the signing loop |
| Sign from the all-zero seed instead of the caller's seed, once per set | Both `sign_from_seed` policy clauses |

### Exact signing mutations

`python3 -I tools/plant_verify.py --exact` tries 24 changes on disposable copies. The clean trial must pass first. Each change must cause a refusal at the specified Rattle goal or AnTT declaration, including private lemmas. The twin stays unchanged.

| Change | Expected refusal |
|---|---|
| Cancel 128 in the final inverse scaling in place of 256 | `cancel-256` |
| Require strictly fewer than τ nonzero challenge coefficients | `sample-sparse` |
| Drop the multiplier when a polynomial coefficient wraps | `combine-shift` |
| Require ‖cs₂‖∞ < β | `cs₂-norm` |
| Remove the margin b from the low-part sum bound | `sum-small` |
| Swap the high and low hint inputs | `hint-vector` |
| Exclude a hint of weight exactly ω from the success condition | `sign-candidate` |
| Advance κ by 1 after rejection, or split at 813 attempts | `one-step` or `split-internal` |
| Hash the mask seed in place of μ, omit β from the low check, subtract β from the ct₀ threshold, or reject weight ω | `candidate-code` |
| Return success for an invalid key or exhaustion, or report exhaustion after serializing a signature | The corresponding `sign_internal` return’s `exact` clause |
| Return success for an overlong context or forward the context as the message | The corresponding `sign_mut` return’s `exact` clause |
| Pass the context for the message to `sign`’s callee or zero the caller's randomness in `sign_from_seed`, once per set | Both public paths’ `exact` clauses |
| Exclude exhaustion instead of invalid keys, once per set | Both `sign_from_seed` functions’ `seeded` clauses |

## What is not proved

- The library checks decoded s₁ and s₂ before signing. FIPS 204 does not
  require this check, and there is no equality claim for the signature a
  twin might produce on a key the library rejects.
- The proof gives no guarantee of acceptance within 814 attempts and no
  probability bound. Exhaustion leaves the twin free to succeed later.
  The reviewed link from the bounded twin to unbounded FIPS 204 retains
  the sampler limits described in [SPEC-REVIEW.md](SPEC-REVIEW.md).
