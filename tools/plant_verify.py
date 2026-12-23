"""Check the ML-DSA Verify or KeyGen contracts against individual source changes.

First run bazel run //mldsa:mldsa.dev -- --only ml_dsa_
Then run python3 -I tools/plant_verify.py [--check] [--keygen]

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


def trial(work, *prefixes, local=False):
    args = [RUNNER]
    # The KeyGen mutations target individual contracts. Check the same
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
    if f"`{prefix}`" in output and re.search(rf"goal [^,]*{goal},", output):
        return True
    for file, location in re.findall(r"--> (mldsa/proofs/\w+\.antt):(\d+):", output):
        declarations = (ROOT / file).read_text().splitlines()
        for line in reversed(declarations[:int(location)]):
            if line.startswith("pub "):
                if line.startswith(f"pub {prefix}-{goal} "):
                    return True
                break
    return False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="only check the patches")
    parser.add_argument("--keygen", action="store_true", help="check the key generation contracts")
    args = parser.parse_args()
    plants = KEYGEN_PLANTS if args.keygen else PLANTS
    if args.keygen:
        targets = [tuple(dict.fromkeys(plant[4] for plant in plants))]
    else:
        targets = [("ml_dsa_",), ("encoding-signature-deserialize",)]
    for name, file, old, *_ in plants:
        if (ROOT / "mldsa/src" / file).read_text().count(old) != 1:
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
        for prefixes in targets:
            clean = trial(work, *prefixes, local=args.keygen)
            if clean.returncode:
                raise SystemExit(f"Clean trial failed for {prefixes}\n{clean.stdout}")
        failures = []
        for name, file, old, new, prefix, goal in plants:
            path = work / "_main/mldsa/src" / file
            source = path.read_text()
            path.write_text(source.replace(old, new))
            result = trial(work, prefix, local=args.keygen)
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
