"""Runs the published ML-DSA-65 and ML-DSA-87 test vectors through the mldsacli driver.

    python3 -I tests/vectors.py bazel-bin/cli/mldsacli

Sources (SOURCES.md has commits and hashes):
- NIST ACVP: key generation from ξ; signing (deterministic, and hedged with the given rnd)
  and verification through the external, pure interface (FIPS 204 Algorithms 2 and 3),
  with a context.
- Wycheproof: signing from a seed and from an expanded signing key (deterministic, hedged,
  the longest context, contexts that are too long, keys of the wrong length, and the
  rejection loop's boundary cases and long runs); key generation from the seed, checked
  against the published key; and verification (modified signatures, hints out of order or
  too many, infinity-norm violations, zero public keys, a missing reduction, and keys and
  signatures of the wrong length).
- CCTV's accumulated tests (testdata/cctv/PROVENANCE.md): 100 and 10,000 key pairs, each
  with a deterministic signature over the empty message that must verify, hashed.

Not run, since the API doesn't offer them:
- HashML-DSA (ACVP's `preHash` groups): the port has pure ML-DSA only.
- ML-DSA.Sign_internal and Verify_internal (ACVP's `internal` groups, and Wycheproof's
  tests that give only μ, flagged `Internal`): the API takes a message and a context and
  forms M′ itself, so it can't sign an arbitrary M′ or a precomputed μ.
- ML-DSA-44 (ACVP's groups for it): not ported.

The key policy: signing refuses an expanded signing key whose s1 or s2 holds a coefficient
outside [-η, η], which FIPS 204 does not require (libcrux signs with it). skDecode reads each
coefficient as η - f for a field f of 3 bits (η = 2) or 4 bits (η = 4), so the values it can
give run from η - 7 or η - 15 up to η, and only the negative end can be out of range. So:
- Wycheproof's signing tests flagged `InvalidPrivateKey` expect refusal, and get
  `error InvalidSigningKey`.
- Keys made from an ACVP key, with the first coefficient of s1, or of s2, set to η or -η
  (accepted: the answer must be a well-formed signature, which these tests don't check
  further), or to -η - 1 or the lowest value that the encoding allows (refused with
  `error InvalidSigningKey`).

Results count driver checks: one request and its answer. A source vector can give more
than one check (key generation and signing, for example).

The driver names the error that signing returns: a context longer than 255 bytes gets
`error ContextTooLongError`, and the key policy `error InvalidSigningKey`. A signing key,
verification key or signature of the wrong length gets `invalid` (the API's array types can't
take it). A seed or rnd of the wrong length can't be expressed in the API at all: each such
vector is sent in a process of its own, which must exit with status 2 (malformed input) and
print nothing. Fields are sent as published, empty ones included.
"""

import json
import os
import subprocess
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "testdata")
# testdata/cctv/PROVENANCE.md
CCTV_ACCUMULATED = {
    (65, 100): "8358a1843220194417cadbc2651295cd8fc65125b5a5c1a239a16dc8b57ca199",
    (65, 10000): "5ff5e196f0b830c3b10a9eb5358e7c98a3a20136cb677f3ae3b90175c3ace329",
    (87, 100): "8c3ad714777622b8f21ce31bb35f71394f23bc0fcf3c78ace5d608990f3b061b",
    (87, 10000): "80a8cf39317f7d0be0e24972c51ac152bd2a3e09bc0c32ce29dd82c4e7385e60",
}
SIZES = {65: (1952, 4032, 3309), 87: (2592, 4896, 4627)}  # pk, sk, signature
SEED = RND = 32
ZERO_RND = "00" * RND
# What the driver answers for each kind of signing test that Wycheproof expects to fail: the
# API's SigningError, or `invalid` for a key of the wrong length, which `sign` can't be called with.
SIGNING_REFUSALS = {
    "InvalidContext": "error ContextTooLongError",
    "InvalidPrivateKey": "error InvalidSigningKey",
    "IncorrectPrivateKeyLength": "invalid",
}


class WellFormed:
    """Any well-formed success: hex fields of these byte lengths."""

    def __init__(self, *sizes):
        self.sizes = sizes

    def __str__(self):
        return "hex of " + " and ".join(f"{n} bytes" for n in self.sizes)

    def matches(self, answer):
        fields = answer.split(" ")
        return len(fields) == len(self.sizes) and all(
            len(f) == 2 * n and all(c in "0123456789abcdef" for c in f) for f, n in zip(fields, self.sizes))


class FirstField:
    """A key pair whose public key is this one (Wycheproof gives no expanded signing key)."""

    def __init__(self, pk, sk_size):
        self.pk, self.sk_size = pk.lower(), sk_size

    def __str__(self):
        return f"{self.pk[:48]}... and a {self.sk_size}-byte key"

    def matches(self, answer):
        fields = answer.split(" ")
        return len(fields) == 2 and fields[0] == self.pk and WellFormed(self.sk_size).matches(fields[1])


def load(path):
    with open(os.path.join(ROOT, path)) as f:
        return json.load(f)


def drive(binary, lines):
    result = subprocess.run([binary], input="\n".join(lines) + "\n", capture_output=True, text=True)
    got = result.stdout.splitlines()
    if result.returncode != 0 or len(got) != len(lines):
        raise SystemExit(f"FAIL driver: exit status {result.returncode}, {len(lines)} requests, "
                         f"{len(got)} responses\n{result.stderr[-500:]}")
    return got


class Suite:
    def __init__(self, label):
        self.label = label
        self.cases = []      # (name, request, wanted)
        self.malformed = []  # (name, request)
        self.skipped = {}    # reason -> count

    def add(self, name, line, wanted):
        self.cases.append((name, line, wanted))

    def reject(self, name, line):
        self.malformed.append((name, line))

    def skip(self, reason, count=1):
        self.skipped[reason] = self.skipped.get(reason, 0) + count

    def run(self, binary):
        failures = []
        got = drive(binary, [line for _, line, _ in self.cases]) if self.cases else []
        for (name, line, want), have in zip(self.cases, got):
            if hasattr(want, "matches"):
                ok = want.matches(have)
            else:  # hex from the vectors may be in upper case; the error names are not
                ok = have == (want if want.startswith("error ") else want.lower())
            if not ok:
                failures.append((name, line, str(want), have))
        for name, line in self.malformed:
            result = subprocess.run([binary], input=line + "\n", capture_output=True, text=True)
            if result.returncode != 2 or result.stdout:
                failures.append((name, line, "exit 2, no output",
                                 f"exit {result.returncode}, {len(result.stdout)} bytes out"))
        for name, line, want, have in failures[:10]:
            print(f"FAIL {name}\n  request {line[:100]}\n  want {str(want)[:64]}\n  got  {have[:64]}")
        total = len(self.cases) + len(self.malformed)
        rejected = f", {len(self.malformed)} of them malformed requests that must exit 2" if self.malformed else ""
        print(f"{self.label}: {total - len(failures)} of {total} driver checks passed{rejected}")
        for reason, count in self.skipped.items():
            print(f"  not run: {count} vectors, {reason}")
        return len(failures)


def field(hexstring):
    """An empty byte string is an empty field."""
    return hexstring or ""


def acvp(binary, ps):
    PK, SK, SIG = SIZES[ps]
    name_of = f"ML-DSA-{ps}"
    suite = Suite(f"{name_of} ACVP")
    for group in load("acvp/ML-DSA-keyGen-FIPS204-internalProjection.json")["testGroups"]:
        if group["parameterSet"] != name_of:
            continue
        for t in group["tests"]:
            suite.add(f"ACVP keyGen {t['tcId']}", f"keygen {ps} {t['seed']}", f"{t['pk']} {t['sk']}")

    def interface(group):
        if group["signatureInterface"] == "internal":
            return "ML-DSA.Sign_internal/Verify_internal (the internal interface)"
        if group["preHash"] == "preHash":
            return "HashML-DSA (pre-hash)"
        assert group["preHash"] == "pure" and not group["externalMu"], group["tgId"]
        return None

    for group in load("acvp/ML-DSA-sigGen-FIPS204-internalProjection.json")["testGroups"]:
        if group["parameterSet"] != name_of:
            continue
        reason = interface(group)
        if reason:
            suite.skip(reason, len(group["tests"]))
            continue
        for t in group["tests"]:
            rnd = ZERO_RND if group["deterministic"] else t["rnd"]
            kind = "deterministic" if group["deterministic"] else "hedged"
            suite.add(f"ACVP sigGen {kind} {t['tcId']}",
                      f"sign {ps} {t['sk']} {field(t['message'])} {field(t['context'])} {rnd}", t["signature"])

    for group in load("acvp/ML-DSA-sigVer-FIPS204-internalProjection.json")["testGroups"]:
        if group["parameterSet"] != name_of:
            continue
        reason = interface(group)
        if reason:
            suite.skip(reason, len(group["tests"]))
            continue
        for t in group["tests"]:
            want = "valid" if t["testPassed"] else "invalid"
            suite.add(f"ACVP sigVer {t['tcId']} ({t['reason']})",
                      f"verify {ps} {t['pk']} {field(t['message'])} {field(t['context'])} {t['signature']}", want)
    return suite.run(binary)


def wycheproof(binary, ps):
    PK, SK, SIG = SIZES[ps]
    suite = Suite(f"ML-DSA-{ps} Wycheproof")
    internal = "ML-DSA.Sign_internal with a given μ (Wycheproof's Internal tests)"

    def label(kind, t):
        return f"Wycheproof {kind} {t['tcId']} {','.join(t['flags'])}".rstrip()

    for group in load(f"wycheproof/mldsa_{ps}_sign_seed_test.json")["testGroups"]:
        seed, pk = group["privateSeed"], group["publicKey"]
        if len(seed) == 2 * SEED:
            suite.add(f"Wycheproof sign_seed key {group['publicKey'][:16]}", f"keygen {ps} {seed}",
                      FirstField(pk, SK))
        for t in group["tests"]:
            if "msg" not in t:
                assert "Internal" in t["flags"], label("sign_seed", t)
                suite.skip(internal)
                continue
            rnd = t.get("rnd", ZERO_RND)
            line = f"sign-seed {ps} {field(seed)} {field(t['msg'])} {field(t.get('ctx'))} {rnd}"
            if len(seed) != 2 * SEED:
                assert t["result"] == "invalid", label("sign_seed", t)
                suite.reject(label("sign_seed", t) + " (seed)", line)
            elif t["result"] == "invalid":
                assert t["flags"] == ["InvalidContext"], label("sign_seed", t)
                suite.add(label("sign_seed", t), line, "error ContextTooLongError")
            else:
                suite.add(label("sign_seed", t), line, t["sig"])

    for group in load(f"wycheproof/mldsa_{ps}_sign_noseed_test.json")["testGroups"]:
        sk = group["privateKey"]
        for t in group["tests"]:
            if "msg" not in t:
                assert "Internal" in t["flags"], label("sign_noseed", t)
                suite.skip(internal)
                continue
            rnd = t.get("rnd", ZERO_RND)
            line = f"sign {ps} {field(sk)} {field(t['msg'])} {field(t.get('ctx'))} {rnd}"
            if t["result"] == "invalid":
                assert len(t["flags"]) == 1 and t["flags"][0] in SIGNING_REFUSALS, label("sign_noseed", t)
                suite.add(label("sign_noseed", t), line, SIGNING_REFUSALS[t["flags"][0]])
            else:
                suite.add(label("sign_noseed", t), line, t["sig"])

    for group in load(f"wycheproof/mldsa_{ps}_verify_test.json")["testGroups"]:
        pk = group["publicKey"]
        for t in group["tests"]:
            line = f"verify {ps} {field(pk)} {field(t['msg'])} {field(t.get('ctx'))} {field(t['sig'])}"
            suite.add(label("verify", t), line, t["result"])
    return suite.run(binary)


def cctv(binary, ps):
    suite = Suite(f"ML-DSA-{ps} CCTV accumulated")
    for n in (100, 10000):
        suite.add(f"CCTV accumulated {n:,}", f"accumulate {ps} {n}", CCTV_ACCUMULATED[(ps, n)])
    return suite.run(binary)


# η, the field width of a coefficient of s1 and s2, and the number of columns (s1's length).
ETA = {65: (4, 4, 5), 87: (2, 3, 7)}


def set_field(encoded, index, width, value):
    """The index-th field of `width` bits, little-endian, set to value."""
    out = bytearray(encoded)
    bit = width * index
    for b in range(width):
        byte, shift = divmod(bit + b, 8)
        out[byte] = (out[byte] & ~(1 << shift)) | (((value >> b) & 1) << shift)
    return bytes(out)


def get_field(encoded, index, width):
    return sum(((encoded[(width * index + b) // 8] >> ((width * index + b) % 8)) & 1) << b for b in range(width))


def key_policy(binary, ps):
    PK, SK, SIG = SIZES[ps]
    eta, width, cols = ETA[ps]
    rows = {65: 6, 87: 8}[ps]
    suite = Suite(f"ML-DSA-{ps} key policy")
    keygen = load("acvp/ML-DSA-keyGen-FIPS204-internalProjection.json")
    t = next(t for g in keygen["testGroups"] if g["parameterSet"] == f"ML-DSA-{ps}" for t in g["tests"])
    sk = bytes.fromhex(t["sk"])
    assert len(sk) == SK
    ring = 32 * width  # bytes of one polynomial of s1 or s2
    s1, s2 = 128, 128 + cols * ring
    # The ACVP key decodes in range: every field is at most 2η.
    assert all(get_field(sk[s1:], k, width) <= 2 * eta for k in range(256 * (cols + rows)))
    for part, offset in (("s1", s1), ("s2", s2)):
        for value, want in ((eta, WellFormed(SIG)), (-eta, WellFormed(SIG)), (-eta - 1, "error InvalidSigningKey"),
                            (eta - (2 ** width - 1), "error InvalidSigningKey")):
            key = sk[:offset] + set_field(sk[offset:offset + ring], 0, width, eta - value) + sk[offset + ring:]
            suite.add(f"{part}[0][0] = {value}", f"sign {ps} {key.hex()}   {ZERO_RND}", want)
    return suite.run(binary)


def main():
    binary = sys.argv[1]
    failures = sum(suite(binary, ps) for ps in (65, 87) for suite in (acvp, wycheproof, cctv, key_policy))
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
