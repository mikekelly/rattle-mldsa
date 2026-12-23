# Reproducing the build and the tests

How to build Rattle's compiler at the pinned commit, check this repository's proofs, and run
every test, with the hashes and times that we measured.

Rattle publishes no binaries, so build its compiler from source. Clone
[anthropics/rattle](https://github.com/anthropics/rattle) next to this repository, as
`../rattle`, check out commit `3237c1496`, and follow its
[README](https://github.com/anthropics/rattle/blob/3237c1496bb7566637d2bacf51c67d8c984d4e56/rattle/README.md)
(an x86-64 Linux host with AVX2, rustup, GCC and GNU tools). In `../rattle/rattle`:

```sh
(cd ../antt && rustup target add x86_64-unknown-linux-musl)
./bootstrap.sh
```

It takes hours. Its build is reproducible, so `../rattle/rattle/build/rattle` should have
SHA-256 `f33002fbf311d44a0c1d4df229dbcbed5bdb06e401a992fb12f615fdc35747e0`. Bazel fetches
rattle-sha3 itself, at the commit pinned in `MODULE.bazel`: `74185faa48d6`, the programme's pin,
whose sponge and one-shot functions carry functional contracts against the FIPS 202 twin (the
earlier pin, `4a6ba8d`, predated them; the code is the same, and the driver built at either
commit is byte for byte the same executable).

Then, with [Bazelisk](https://github.com/bazelbuild/bazelisk) as `bazel`:

```sh
bazel build //fips204 //mldsa //cli:mldsacli          # exit 0: the proofs check, and the driver has its verdict
bazel build //fips204/kats:fips204_kats                # the twin's 129 known answers: about 10 minutes on 8 cores
python3 -I tests/vectors.py bazel-bin/cli/mldsacli     # ACVP, Wycheproof, key policy and CCTV
python3 -I tests/openssl.py bazel-bin/cli/mldsacli     # interoperability: needs OpenSSL 3.5 or later
echo "accumulate 87 10000" | bazel-bin/cli/mldsacli    # 80a8cf39…
```

The first build also checks the proofs of Rattle's standard library and of rattle-sha3: about
3 minutes on 8 cores for us. After that, a change to `mldsa` rechecks it in under a minute.
`bazel build //...` builds everything, the known answers among them: from a fresh clone, 12
minutes on 8 cores for us. At the earlier Verify milestone on 23 December 2026, `bazel build --jobs=1 //...` passed all eight targets
with the shared cache, including the 129 known answers and the driver's verdict.
That milestone's driver had SHA-256
`4c33e2082a4fee0825bbfb41be0f2bfa8fb74d6a2978c1c73b15b9a0e452fbb2`,
unchanged from `6982375`. The Rattle compiler and rattle-sha3 pins are those above.

At that build both Python suites passed. `tests/vectors.py` checked 485 requests
for ML-DSA-65 and 498 for ML-DSA-87. `tests/openssl.py` passed 1,050 checks with
OpenSSL 3.5.5, 25 rounds per set and seed 1. [TESTING.md](TESTING.md) lists the
counts and exclusions by suite.

### Integrated KeyGen and signing build

On 23 December 2026 [`4bba3e0`](https://github.com/mikekelly/rattle-mldsa/commit/4bba3e01f55173e9b1780b80059f7ec7afe050ac)
passed `bazel build //...` on all eight targets, including the driver's verdict,
using one job and the shared disk cache. The executable and verdict both had
SHA-256 `152fa9848b3d85c6682a062316daf545d63348ab7c3d3daf92bc4a622c852a1b`.
The compiler hash was unchanged. This build includes the 2^64-byte limit on
each RejBoundedPoly stream.

All 983 driver checks passed, 485 for ML-DSA-65 and 498 for ML-DSA-87. The
OpenSSL 3.5.5 suite passed 1,050 interoperability checks with seed 1. This
tests signature equality on the selected inputs. That revision still left the first accepted signing
candidate open.

### Exact signing build

The [exact signer](https://github.com/mikekelly/rattle-mldsa/commit/7a6280f45b4b9fb3bb310567023669ebbaf65aff)
passed `bazel build //...` on 23 December 2026 using one job and the shared
cache. All eight targets passed. The driver and its verdict have the same
SHA-256 as at `4bba3e0`. The two Python suites passed 983 driver checks
and 1,050 OpenSSL 3.5.5 comparisons. No executable operation, sampler limit
or twin changed. See [the signing proof](PROOFS.md#signing-from-a-key-or-seed)
for the first accepted candidate and the precise result on exhaustion.

At [`165b58d`](https://github.com/mikekelly/rattle-mldsa/commit/165b58d77040fe84503cb777cfffc0b12e4f47b4)
the [generated-key proof](PROOFS.md#why-a-generated-signing-key-always-passes)
also passed the eight-target build and the same 983 driver and 1,050
interoperability checks. Both driver and verdict hashes remained unchanged.

Settings for one machine, such as `--jobs`, go in an untracked `user.bazelrc`.
While editing proofs,
`bazel run //mldsa:mldsa.dev -- --only PREFIX` checks a part in seconds. To regenerate the
known-answer tests, run `python3 -I tools/antt_kats_204.py`.

## Checking the verification contracts

Run the following from the root of this checkout. The first command prepares
the trial runner and its dependencies. The second uses that runner on a
disposable copy, first on the unchanged code and then once per change.
It exits successfully only if all ten changes are refused at the expected
proof. A trial gives no verdict. The verdict comes from the full build above.

```sh
bazel run //mldsa:mldsa.dev -- --only ml_dsa_
python3 -I tools/plant_verify.py
```

## Checking the key generation contracts

Prepare the trial runner with the same Bazel command as above. Then run
`python3 -I tools/plant_verify.py --keygen` for twelve individual changes in
a disposable copy. The script checks the affected functions against their
callees' contracts. The full build checks those callees and gives the verdict.

The KeyGen branch passed a focused trial of the changed functions, including
both public entry points. The command below uses the trial runner from
the root of its runfiles. This intermediate check gives no driver verdict.

```sh
runner="$PWD/bazel-bin/mldsa/mldsa.dev"
(cd "$runner.runfiles/_main" && "$runner" --no-callees \
  --only sample-sample_four --only sample-rejection_sample_less_than_eta \
  --only simd-portable-sample-rejection_sample_less_than_eta \
  --only samplex4-sample_s1 --only sample-add_error \
  --only ml_dsa_generic-generate_key_pair --only ml_dsa_65-generate_key_pair \
  --only ml_dsa_87-generate_key_pair --only arithmetic-power2round_vector \
  --only matrix-compute_as1_plus_s2 --only encoding-signing_key-generate_serialized)
```

## Checking the signing contracts

After preparing the trial runner above, run the signing mutations with

```sh
python3 -I tools/plant_verify.py --sign
```

This checks the unmodified copy first and then one change at a time.
Use `--check` to check only that the patches still match, or `--plant sign-tie`
to select a particular change. See [PROOFS.md](PROOFS.md#signing-mutations)
for the expected failures. A trial gives no verdict.


## Checking the first accepted signing candidate

Prepare the trial runner as above. Run
`python3 -I tools/plant_verify.py --exact` for the
[24 exact signing checks](PROOFS.md#exact-signing-mutations).
The harness checks a clean copy before each suite and requires a diagnostic
at the intended proof declaration or generated goal. Use `--check` to check
only the patches. Each trial uses the callees' contracts. The full build
checks those callees.
