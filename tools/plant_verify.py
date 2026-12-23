"""Check the ML-DSA Verify and signing contracts against individual source changes.

First run bazel run //mldsa:mldsa.dev -- --only ml_dsa_
Then run python3 -I tools/plant_verify.py [--check] [--sign]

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


SIGNING_PLANTS = [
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
        "sign-clear-" + parameter_set, f"ml_dsa_{parameter_set}.rt",
        "*signature = [0u8; SIGNATURE_SIZE];\n    ml_dsa_generic::sign_mut(parameters(), signing_key,",
        "*signature = [1u8; SIGNATURE_SIZE];\n    ml_dsa_generic::sign_mut(parameters(), signing_key,",
        f"ml_dsa_{parameter_set}-sign", "returns-clause-output",
    ))


def plant_path(file):
    return Path("mldsa", "proofs" if file.endswith(".antt") else "src", file)


def trial(work, *prefixes):
    return subprocess.run(
        [RUNNER, *(arg for prefix in prefixes for arg in ("--only", prefix))], cwd=work / "_main",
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
    parser.add_argument("--sign", action="store_true", help="check the signing changes")
    parser.add_argument("--plant", action="append", help="run just the named change (repeatable)")
    args = parser.parse_args()
    plants = SIGNING_PLANTS if args.sign else PLANTS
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
        prefixes = ("ml_dsa_", "encoding-signature-deserialize")
        if args.sign:
            prefixes = ("ml_dsa_", "sample-sample_mask", "sample-add_error_domain_separator",
                        "ntt-ntt_vector", "encoding-t0", "simd-portable-arithmetic-compute",
                        "arithmetic-vector_infinity_norm_exceeds")
        clean = trial(work, *prefixes)
        if clean.returncode:
            raise SystemExit(f"Clean trial failed\n{clean.stdout}")
        failures = []
        for name, file, old, new, prefix, goal in plants:
            path = work / "_main" / plant_path(file)
            source = path.read_text()
            path.write_text(source.replace(old, new))
            result = trial(work, *prefixes)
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
