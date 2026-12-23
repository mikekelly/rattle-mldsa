"""Check the ML-DSA verification, key generation and signing contracts against individual source changes.

First run bazel run //mldsa:mldsa.dev -- --only ml_dsa_
Then run python3 -I tools/plant_verify.py [--check] [--sign | --keygen | --exact]

Each check uses the generated Rattle trial runner with its regular dependencies
and a disposable copy of mldsa. The clean copy must pass first. A failed
command counts only when the expected proof goal appears in its diagnostic.
Use --exact for signing candidate selection and both public signing paths.
"""

import argparse
import os
import re
from pathlib import Path
import shutil
import subprocess
import tempfile
from typing import NamedTuple

ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / "bazel-bin/mldsa/mldsa.dev"
RUNFILES = RUNNER.with_suffix(".dev.runfiles")
GENERIC = "ml_dsa_generic.rt"
SIGN_INTERNAL = "ml_dsa_generic-sign_internal"


class Proof(NamedTuple):
    file: str
    declaration: str


def signing_lemma(name, file, old, new, declaration):
    return name, file, old, new, SIGN_INTERNAL, Proof(file, declaration)


PLANTS = [
    ("hint-error", "encoding/signature.rt",
     "Err(VerificationError::MalformedHintError)\n    } else",
     "Err(VerificationError::SignerResponseExceedsBoundError)\n    } else",
     "encoding-signature-deserialize", "clause-refusal"),
    ("hint-refusal", GENERIC,
     "Err(e) => return Err(e),\n    };\n    prove! { specs.polys_bounded 524288 deserialized_signer_response",
     "Err(e) => return Ok(()),\n    };\n    prove! { specs.polys_bounded 524288 deserialized_signer_response",
     "ml_dsa_generic-verify_internal", "returns-in-Err-clause-twin"),
    ("norm-refusal", GENERIC,
     "return Err(VerificationError::SignerResponseExceedsBoundError);",
     "return Ok(());",
     "ml_dsa_generic-verify_internal", "returns-then-vector_infinity_norm_exceeds-clause-twin"),
    ("comparison-success", GENERIC,
     "if deserialized_commitment_hash == recomputed_commitment_hash {\n        return Ok(());",
     "if deserialized_commitment_hash == recomputed_commitment_hash {\n        return Err(VerificationError::CommitmentHashesDontMatchError);",
     "ml_dsa_generic-verify_internal", "returns-then-eq-clause-twin"),
    ("comparison", GENERIC,
     "return Err(VerificationError::CommitmentHashesDontMatchError);",
     "return Ok(());",
     "ml_dsa_generic-verify_internal", "returns-clause-twin"),
    ("context-error", GENERIC,
     "return Err(VerificationError::VerificationContextTooLongError),",
     "return Err(VerificationError::MalformedHintError),",
     "ml_dsa_generic-verify", "returns-in-Err-clause-twin"),
]
for parameter_set in ("65", "87"):
    other = "87" if parameter_set == "65" else "65"
    PLANTS.append((
        "parameters-" + parameter_set, f"ml_dsa_{parameter_set}.rt",
        f"specs.params_of result fips.ML_DSA_{parameter_set}",
        f"specs.params_of result fips.ML_DSA_{other}",
        f"ml_dsa_{parameter_set}-parameters", "returns-clause-twin",
    ))
    PLANTS.append((
        "message-context-" + parameter_set, f"ml_dsa_{parameter_set}.rt",
        "ml_dsa_generic::verify(parameters(), verification_key, message, context, signature)",
        "ml_dsa_generic::verify(parameters(), verification_key, context, message, signature)",
        f"ml_dsa_{parameter_set}-verify", "returns-clause-twin",
    ))


KEYGEN_PLANTS = [
    ("matrix-add", "matrix.rt",
     "&s1_s2[columns_in_a + i]", "&s1_s2[i]",
     "matrix-compute_as1_plus_s2", "loop-i-2-preserved"),
    ("round-high", "arithmetic.rt",
     "(map specs.poly t1.new ≡ (fips.vec_Power2Round (map specs.poly t.old)).0)",
     "(map specs.poly t1.new ≡ (fips.vec_Power2Round (map specs.poly t.old)).1)",
     "arithmetic-power2round_vector", "returns-clause-twin"),
    ("key-encoding", "encoding/signing_key.rt",
     ".copy_from_slice(seed_signing);", ".copy_from_slice(seed_matrix);",
     "encoding-signing_key-generate_serialized", "loop-i-init"),
    ("eta-two-low", "simd/portable/sample.rt",
     "let try_0_comp = try_0 < 15;", "let try_0_comp = try_0 < 14;",
     "simd-portable-sample-rejection_sample_less_than_eta_equals_2", "loop-i-preserved"),
    ("eta-four-high", "simd/portable/sample.rt",
     "let try_1_comp = try_1 < 9;", "let try_1_comp = try_1 < 8;",
     "simd-portable-sample-rejection_sample_less_than_eta_equals_4", "loop-i-preserved"),
    ("separator", "sample.rt",
     "out[65] = (domain_separator >> 8)", "out[65] = (domain_separator >> 9)",
     "sample-add_error_domain_separator", "returns"),
    ("stream", "sample.rt",
     "add_error_domain_separator(seed, start_index + 2);", "add_error_domain_separator(seed, start_index + 1);",
     "sample-sample_four_error_ring_elements", "returns-clause-twin"),
    ("last-group", "samplex4.rt",
     "(len - remainder) as u16, s1_s2", "0u16, s1_s2",
     "samplex4-sample_s1_and_s2", "returns-clause-twin"),
    ("dimensions", GENERIC,
     "shake.absorb_final(&[p.rows_in_a as u8, p.columns_in_a as u8]);",
     "shake.absorb_final(&[p.columns_in_a as u8, p.rows_in_a as u8]);",
     "ml_dsa_generic-generate_key_pair", "returns-clause-twin"),
    ("signing-seed", GENERIC,
     "seed_for_signing,\n        verification_key,", "seed_for_a,\n        verification_key,",
     "ml_dsa_generic-generate_key_pair", "returns-clause-twin"),
]
for parameter_set in ("65", "87"):
    KEYGEN_PLANTS.append((
        "seed-" + parameter_set, f"ml_dsa_{parameter_set}.rt",
        "generate_key_pair(parameters(), randomness, signing_key, verification_key);",
        "generate_key_pair(parameters(), [0u8; 32], signing_key, verification_key);",
        f"ml_dsa_{parameter_set}-generate_key_pair", "returns-clause-twin",
    ))


CANDIDATE = Proof("SignStep.antt", "candidate-code")
SIGNING_PLANTS = [
    ("matrix-mask", "matrix.rt",
     "&matrix[i * columns_in_a + j]", "&matrix[j]",
     "matrix-compute_matrix_x_mask", "loop-j-preserved"),
    ("vector-challenge", "matrix.rt",
     "ntt_multiply_montgomery(&mut vector[i], ring_element);",
     "ntt_multiply_montgomery(&mut vector[i], &PolynomialRingElement::zero());",
     "matrix-vector_times_ring_element", "loop-i-preserved"),
    ("decompose-low", "arithmetic.rt",
     "(map specs.poly low.new ≡ fips.vec_LowBits p (map specs.poly t.now))",
     "(map specs.poly low.new ≡ fips.vec_HighBits p (map specs.poly t.now))",
     "arithmetic-decompose_vector", "returns-clause-twin"),
    ("decompose-repeat", "arithmetic.rt",
     "&t[i].simd_units[j],", "&t[i].simd_units[0],",
     "arithmetic-decompose_vector", "loop-j-preserved"),
    ("sign-hint-high", "arithmetic.rt",
     "&high[i].simd_units[j],", "&high[i].simd_units[0],",
     "arithmetic-make_hint", "loop-j-preserved"),
    ("sign-seed", GENERIC,
     "shake.absorb(seed_for_signing);", "shake.absorb(seed_for_a);",
     "ml_dsa_generic-sign_internal", "loop-attempt-init"),
    ("sign-key-error", GENERIC,
     "return Err(SigningError::InvalidSigningKey);",
     "return Err(SigningError::RejectionSamplingError);",
     "ml_dsa_generic-sign_internal", "returns-then-not-secret_vectors_in_range-clause-policy"),
    ("sign-context-error", GENERIC,
     "return Err(SigningError::ContextTooLongError),",
     "return Err(SigningError::InvalidSigningKey),",
     "ml_dsa_generic-sign_mut", "returns-in-Err-clause-policy"),
    ("sign-norm", GENERIC,
     "(1 << p.gamma1_exponent) - p.beta) {",
     "(1 << p.gamma1_exponent) - p.beta + 1) {",
     SIGN_INTERNAL, CANDIDATE),
    ("mask-hash", "sample.rt",
     "&seed0, &seed1, &seed2, &seed3, &mut out0, &mut out1, &mut out2, &mut out3,",
     "&seed0, &seed2, &seed1, &seed3, &mut out0, &mut out1, &mut out2, &mut out3,",
     "sample-sample_mask_vector", "loop-i-init"),
    ("mask-extra", "sample.rt",
     "sample_mask_ring_element(&seed, &mut mask[i],",
     "sample_mask_ring_element(&seed0, &mut mask[i],",
     "sample-sample_mask_vector", "loop-i-preserved"),
    ("sign-ntt", "ntt.rt", "ntt(&mut vector[i]);", "",
     "ntt-ntt_vector", "loop-i-preserved"),
    ("sign-t0", "encoding/t0.rt", "ntt(&mut ring_elements[i]);", "",
     "encoding-t0-deserialize_to_vector_then_ntt", "loop-i-preserved"),
    ("sign-check", GENERIC,
     "ntt_vector(s2);\n    in_range", "ntt_vector(s2);\n    !in_range",
     "ml_dsa_generic-deserialize_secret_vectors_then_ntt", "returns-clause-twin"),
    ("sign-tie", "simd/portable/arithmetic.rt",
     "(low == -gamma2 && high != 0)", "(low == -gamma2 && high == 0)",
     "simd-portable-arithmetic-compute_one_hint", "clause-exact"),
    ("sign-boundary", "arithmetic.rt",
     "result ≡ leb b (fips.vec_norm (map specs.poly vector.now))",
     "result ≡ ltb b (fips.vec_norm (map specs.poly vector.now))",
     "arithmetic-vector_infinity_norm_exceeds", "returns-clause-twin"),
    signing_lemma("sign-prefix", "SignTwin.antt",
        "(Sign_loop more p A s t u μ seed (κ + n * ℓ p))",
        "(Sign_loop more p A s t u μ seed (κ + n))",
        "split-sign-loop"),
]
for parameter_set in ("65", "87"):
    SIGNING_PLANTS.append((
        "sign-from-seed-" + parameter_set, f"ml_dsa_{parameter_set}.rt",
        "generate_key_pair(parameters(), seed, &mut signing_key, &mut verification_key);",
        "generate_key_pair(parameters(), [0u8; 32], &mut signing_key, &mut verification_key);",
        f"ml_dsa_{parameter_set}-sign_from_seed", "returns-clause-policy",
    ))
    SIGNING_PLANTS.append((
        "sign-clear-" + parameter_set, f"ml_dsa_{parameter_set}.rt",
        "*signature = [0u8; SIGNATURE_SIZE];\n    ml_dsa_generic::sign_mut(parameters(), signing_key,",
        "*signature = [1u8; SIGNATURE_SIZE];\n    ml_dsa_generic::sign_mut(parameters(), signing_key,",
        f"ml_dsa_{parameter_set}-sign", "returns-clause-output",
    ))


# Each entry names a function for the trial and the expected refusal.
# Use a goal name for a contract and a file and declaration for a lemma.
EXACT_PLANTS = [
    signing_lemma("inverse-factor", "SignInverse.antt",
        "mul_q 8347681 (mul_q x 256) ≡ x % q",
        "mul_q 8347681 (mul_q x 128) ≡ x % q",
        "cancel-256"),
    signing_lemma("challenge-weight", "SignSparse.antt",
        "(weight c ≤ τ p)", "(weight c < τ p)",
        "sample-sparse"),
    signing_lemma("product-wrap", "SignSparse.antt",
        "shift d r v zero = mul_q (v (d - 1)) r",
        "shift d r v zero = v (d - 1)",
        "combine-shift"),
    signing_lemma("product-bound", "SignNorm.antt",
        "(vec_NTT (skDecode p sk).4))) ≤ β p",
        "(vec_NTT (skDecode p sk).4))) < β p",
        "cs₂-norm"),
    signing_lemma("low-margin", "SignLow.antt",
        "abs_q x < 261888 - b → abs_q y ≤ b",
        "abs_q x < 261888 → abs_q y ≤ b",
        "sum-small"),
    signing_lemma("hint-parts", "SignHint.antt",
        "hint_vector n (map poly L) (map poly H)",
        "hint_vector n (map poly H) (map poly L)",
        "hint-vector"),
    signing_lemma("candidate-weight", "SignCandidate.antt",
        "ltb (ω fp) (count_ones h) ≡ false → cand ≡ some (c_tilde, z, h))\nunfolding Sign_attempt",
        "leb (ω fp) (count_ones h) ≡ false → cand ≡ some (c_tilde, z, h))\nunfolding Sign_attempt",
        "sign-candidate"),
    signing_lemma("retry-step", "SignLoop.antt",
        "signing_loop ref n p A s t u μ seed (κ + ℓ p)",
        "signing_loop ref n p A s t u μ seed (κ + 1)",
        "one-step"),
    signing_lemma("prefix-cut", "SignLoop.antt",
        "continue-sign (sign_slice true 814 0 p sk M' rnd)",
        "continue-sign (sign_slice true 813 0 p sk M' rnd)",
        "split-internal"),
    ("challenge-input", GENERIC,
     "shake.absorb(&message_representative);\n            shake.absorb_final(&commitment_serialized",
     "shake.absorb(&mask_seed);\n            shake.absorb_final(&commitment_serialized",
     SIGN_INTERNAL, CANDIDATE),
    ("low-check", GENERIC,
     "&w0[0..p.rows_in_a], p.gamma2 - p.beta)",
     "&w0[0..p.rows_in_a], p.gamma2)",
     SIGN_INTERNAL, CANDIDATE),
    ("t0-check", GENERIC,
     "&challenge_times_t0[0..p.rows_in_a], p.gamma2)",
     "&challenge_times_t0[0..p.rows_in_a], p.gamma2 - p.beta)",
     SIGN_INTERNAL, CANDIDATE),
    ("hint-check", GENERIC,
     "if ones_in_hint > p.max_ones_in_hint {",
     "if ones_in_hint >= p.max_ones_in_hint {",
     SIGN_INTERNAL, CANDIDATE),
    ("invalid-key-success", GENERIC,
     "return Err(SigningError::InvalidSigningKey);", "return Ok(());",
     SIGN_INTERNAL, "returns-then-not-secret_vectors_in_range-clause-exact"),
    ("early-success", GENERIC,
     "None => return Err(SigningError::RejectionSamplingError),\n    };\n\n    let signer_response",
     "None => return Ok(()),\n    };\n\n    let signer_response",
     SIGN_INTERNAL, "returns-in-None-clause-exact"),
    ("discard-success", GENERIC,
     "p.max_ones_in_hint,\n        signature,\n    );\n\n    Ok(())",
     "p.max_ones_in_hint,\n        signature,\n    );\n\n    Err(SigningError::RejectionSamplingError)",
     SIGN_INTERNAL, "returns-clause-exact"),
    ("long-context-success", GENERIC,
     "Err(_) => return Err(SigningError::ContextTooLongError),", "Err(_) => return Ok(()),",
     "ml_dsa_generic-sign_mut", "returns-in-Err-clause-exact"),
    ("internal-message", GENERIC,
     "signing_key,\n        message,\n        Some(domain_separation_context),",
     "signing_key,\n        context,\n        Some(domain_separation_context),",
     "ml_dsa_generic-sign_mut", "returns-clause-exact"),
]
for parameter_set in ("65", "87"):
    EXACT_PLANTS.append((
        "seed-policy-" + parameter_set, f"ml_dsa_{parameter_set}.rt",
        "result ≢ Err types.types-SigningError.InvalidSigningKey",
        "result ≢ Err types.types-SigningError.RejectionSamplingError",
        f"ml_dsa_{parameter_set}-sign_from_seed", "returns-clause-seeded",
    ))
    EXACT_PLANTS.append((
        "sign-message-" + parameter_set, f"ml_dsa_{parameter_set}.rt",
        "sign_mut(parameters(), signing_key, message, context, randomness, signature)",
        "sign_mut(parameters(), signing_key, context, context, randomness, signature)",
        f"ml_dsa_{parameter_set}-sign", "returns-clause-exact",
    ))
    EXACT_PLANTS.append((
        "seed-sign-randomness-" + parameter_set, f"ml_dsa_{parameter_set}.rt",
        "sign_mut(parameters(), &signing_key, message, context, randomness, signature)",
        "sign_mut(parameters(), &signing_key, message, context, [0u8; SIGNING_RANDOMNESS_SIZE], signature)",
        f"ml_dsa_{parameter_set}-sign_from_seed", "returns-clause-exact",
    ))


def plant_path(file):
    return Path("mldsa", "proofs" if file.endswith(".antt") else "src", file)


def trial(work, *prefixes, local=False):
    args = [RUNNER]
    # The KeyGen and signing mutations target individual contracts. Check the same
    # functions on the clean copy, with callees checked in the full build.
    if local:
        args.append("--no-callees")
    for prefix in prefixes:
        args.extend(["--only", prefix])
    return subprocess.run(
        args, cwd=work / "_main",
        env=dict(os.environ, RATTLE_DEV_STATE=str(work / "state")),
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )


def declaration_at(path, location):
    # A top-level signature can be public or private and may bind a level
    # before the colon. Do not look past a private lemma to a public one.
    lines = path.read_text().splitlines()
    if not 1 <= location <= len(lines):
        return None
    for i in range(location - 1, -1, -1):
        # A long declaration can put its colon on the following line.
        header = "\n".join(lines[i:i + 2])
        match = re.match(r"^(?:(?:abbrev|unfoldable|pub) +)*([^\s:]+)(?: +\{[^}\n]*\})?\s*:", header)
        if match:
            return match[1]
    return None


def refused_at(output, proofs, prefix, goal):
    lemma = isinstance(goal, Proof)
    declaration = goal.declaration if lemma else f"{prefix}-{goal}"
    for error in re.split(r"^error: ", output, flags=re.MULTILINE)[1:]:
        # Rattle names unproved goals. Two older tests select a named
        # clause across the different return paths that can generate it.
        if not lemma and error.startswith(f"`{prefix}` "):
            for name in re.findall(r"^ +goal ([^,\s]+),", error, re.MULTILINE):
                if name == goal or (goal.startswith("clause-") and name.endswith("-" + goal)):
                    return True
        # AnTT points to the failed declaration. Read the actual mutated
        # copy so the line number remains correct even after an insertion.
        where = re.search(r"^ *--> mldsa/proofs/(\w+\.antt):(\d+):", error, re.MULTILINE)
        if where and (not lemma or where[1] == goal.file):
            if declaration_at(proofs / where[1], int(where[2])) == declaration:
                return True
    return False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="only check the patches")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--keygen", action="store_true", help="check the key generation contracts")
    group.add_argument("--sign", action="store_true", help="check the signing changes")
    group.add_argument("--exact", action="store_true", help="check the exact signing contracts")
    parser.add_argument("--plant", action="append", help="run just the named change (repeatable)")
    args = parser.parse_args()
    if args.exact:
        plants = EXACT_PLANTS
    elif args.sign:
        plants = SIGNING_PLANTS
    elif args.keygen:
        plants = KEYGEN_PLANTS
    else:
        plants = PLANTS
    if args.plant:
        unknown = set(args.plant).difference(plant[0] for plant in plants)
        if unknown:
            parser.error("Unknown changes " + ", ".join(sorted(unknown)))
        plants = [plant for plant in plants if plant[0] in args.plant]
    for name, file, old, *_ in plants:
        if (ROOT / plant_path(file)).read_text().count(old) != 1:
            raise SystemExit(f"{name} no longer matches exactly once in {file}")
    if args.check:
        print(f"{len(plants)} patches match")
        return
    if not (RUNFILES / "_main").is_dir():
        raise SystemExit("Run bazel run //mldsa:mldsa.dev -- --only ml_dsa_ first")
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        for directory in RUNFILES.iterdir():
            if directory.is_dir() and directory.name != "_main":
                (work / directory.name).symlink_to(directory)
        shutil.copytree(ROOT / "mldsa", work / "_main/mldsa")
        (work / "_main/fips204").symlink_to(RUNFILES / "_main/fips204")
        # Seed the isolated incremental cache from the local runner if available.
        cache = RUNNER.with_suffix(".dev.state")
        if cache.is_dir():
            shutil.copytree(cache, work / "state", ignore=shutil.ignore_patterns("lock"))
        local = args.keygen or args.sign or args.exact
        prefixes = tuple(dict.fromkeys(p[4] for p in plants)) if local else (
            "ml_dsa_", "encoding-signature-deserialize")
        clean = trial(work, *prefixes, local=local)
        if clean.returncode:
            raise SystemExit(f"Clean trial failed\n{clean.stdout}")
        failures = []
        for name, file, old, new, prefix, goal in plants:
            path = work / "_main" / plant_path(file)
            source = path.read_text()
            path.write_text(source.replace(old, new))
            try:
                result = trial(work, prefix, local=True) if local else trial(work, *prefixes)
                refused = result.returncode == 1 and refused_at(
                    result.stdout, work / "_main/mldsa/proofs", prefix, goal)
            finally:
                path.write_text(source)
            if not refused:
                failures.append(name)
                print(f"Expected proof refusal missing for {name}\n{result.stdout}", flush=True)
                continue
            target = f"{goal.file} {goal.declaration}" if isinstance(goal, Proof) else f"{prefix} {goal}"
            print(f"{name} refused by {target}", flush=True)
        if failures:
            raise SystemExit("Unexpected results for " + ", ".join(failures))


if __name__ == "__main__":
    main()
