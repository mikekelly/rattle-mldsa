"""Check the ML-DSA verification, key generation and signing contracts against individual source changes.

First run bazel run //mldsa:mldsa.dev -- --only ml_dsa_
Then run python3 -I tools/plant_verify.py [--check] [--sign | --keygen]

Each check uses the generated Rattle trial runner with its regular dependencies
and a disposable copy of mldsa. The clean copy must pass first. A failed
command counts only when the expected proof goal appears in its diagnostic.
"""

import argparse
import os
import re
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
RUNNER = ROOT / "bazel-bin/mldsa/mldsa.dev"
RUNFILES = RUNNER.with_suffix(".dev.runfiles")
GENERIC = "ml_dsa_generic.rt"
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
     "ml_dsa_generic-sign_internal", "loop-attempt-preserved"),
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
    ("sign-prefix", "SignTwin.antt",
     "(Sign_loop more p A s t u μ seed (κ + n * ℓ p))",
     "(Sign_loop more p A s t u μ seed (κ + n))",
     "split-sign", "loop"),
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


def refused_at(output, prefix, goal):
    # Rattle names unproved goals. For handwritten answers AnTT instead
    # points at a line in the declaration whose type no longer checks.
    for error in output.split("error: "):
        if error.startswith(f"`{prefix}`") and re.search(rf"goal [^,]*{goal},", error):
            return True
    for file, location in re.findall(r"--> mldsa/proofs/(\w+\.antt):(\d+):", output):
        declarations = (ROOT / "mldsa/proofs" / file).read_text().splitlines()
        for line in reversed(declarations[:int(location)]):
            if line.startswith("pub "):
                if line.startswith(f"pub {prefix}-{goal} "):
                    return True
                break
    return False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="only check the patches")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--keygen", action="store_true", help="check the key generation contracts")
    group.add_argument("--sign", action="store_true", help="check the signing changes")
    parser.add_argument("--plant", action="append", help="run just the named change (repeatable)")
    args = parser.parse_args()
    plants = SIGNING_PLANTS if args.sign else KEYGEN_PLANTS if args.keygen else PLANTS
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
        # The split-sign-loop proof belongs to the signing loop's module.
        def target(prefix):
            return "ml_dsa_generic-sign_internal" if prefix == "split-sign" else prefix

        local = args.keygen or args.sign
        prefixes = tuple(dict.fromkeys(target(p[4]) for p in plants)) if local else (
            "ml_dsa_", "encoding-signature-deserialize")
        clean = trial(work, *prefixes, local=local)
        if clean.returncode:
            raise SystemExit(f"Clean trial failed\n{clean.stdout}")
        failures = []
        for name, file, old, new, prefix, goal in plants:
            path = work / "_main" / plant_path(file)
            source = path.read_text()
            path.write_text(source.replace(old, new))
            result = trial(work, target(prefix), local=True) if local else trial(work, *prefixes)
            path.write_text(source)
            if result.returncode != 1 or not refused_at(result.stdout, prefix, goal):
                failures.append(name)
                print(f"Expected proof refusal missing for {name}\n{result.stdout}", flush=True)
                continue
            print(f"{name} refused by {prefix} {goal}", flush=True)
        if failures:
            raise SystemExit("Unexpected results for " + ", ".join(failures))


if __name__ == "__main__":
    main()
