"""Interoperability with OpenSSL's ML-DSA-65 and ML-DSA-87 (3.5 or later), an independent
implementation.

    python3 -I tests/openssl.py bazel-bin/cli/mldsacli [COUNT [SEED]]

For each parameter set, COUNT rounds (25 by default) from Python's `random`, seeded with SEED
(1 by default). Each round draws a seed ξ, a message (its length cycles through 0, 1, 64, 135,
136, 137 and 4096 bytes, then one of up to 8192 at random), a context (255 bytes, 1 byte, then
2 to 254 at random, in turn) and a 32-byte rnd, and checks:
- both make a key pair from ξ (`openssl genpkey -pkeyopt hexseed:`), and the verification
  keys and the signing keys (skEncode's 4032 or 4896 bytes, which `openssl pkey -text` prints
  as `priv`) are equal byte for byte;
- three signatures, each equal byte for byte: deterministic (rnd = 0, OpenSSL's
  `deterministic:1`) with the empty context, deterministic with the round's context, and
  hedged with the round's rnd (OpenSSL's `test-entropy`) and context;
- the driver verifies each of OpenSSL's signatures, and OpenSSL verifies each of the driver's
  under the driver's verification key;
- with one bit of the driver's deterministic signature with a context changed, or of the
  message (an empty message gets one byte instead) or of the context, the driver says
  `invalid` and OpenSSL says "Verification failure";
- with a 256-byte context, the driver's `sign` says `error ContextTooLongError` and its
  `verify` says `invalid`, and OpenSSL refuses to sign or verify: exit status 1, with
  "too small buffer" (its rejection of the parameter) in the error output. Any other failure
  of OpenSSL fails the check.

OpenSSL signs with `openssl dgst -sign KEY.pem -sigopt deterministic:1` (or
`-sigopt hextest-entropy:RND`), adding `-sigopt hexcontext-string:CTX` for a non-empty context,
and verifies with `openssl dgst -verify PK.der -keyform DER -signature SIG` (the same context
option), where PK.der is OpenSSL's SubjectPublicKeyInfo prefix followed by the driver's
verification key. It uses `dgst` (one-shot, no digest), since `openssl pkeyutl -rawin` won't
read an empty message.

The script fails unless every round ran all of its checks and the rounds included an empty
message and a 255-byte context.
"""

import os
import random
import re
import subprocess
import sys
import tempfile

SIZES = {65: (1952, 4032, 3309), 87: (2592, 4896, 4627)}  # pk, sk, signature
ZERO_RND = bytes(32)
LENGTHS = (0, 1, 64, 135, 136, 137, 4096, None)  # None: drawn from 0 to 8192
CHECKS_PER_ROUND = 2 + 3 * 3 + 2 * 3 + 4


def run_openssl(*args):
    return subprocess.run(["openssl", *args], capture_output=True)


def openssl(*args):
    result = run_openssl(*args)
    if result.returncode != 0:
        raise SystemExit(f"FAIL openssl {args[0]}: exit {result.returncode}\n{result.stderr.decode()[-500:]}")
    return result.stdout


def drive(binary, lines):
    result = subprocess.run([binary], input="\n".join(lines) + "\n", capture_output=True, text=True)
    got = result.stdout.splitlines()
    if result.returncode != 0 or len(got) != len(lines):
        raise SystemExit(f"FAIL driver: exit {result.returncode}, {len(lines)} requests, {len(got)} responses")
    return got


def unhex(text):
    """The bytes of a hex answer, or b"" for `invalid` and anything else that isn't hex."""
    try:
        return bytes.fromhex(text)
    except ValueError:
        return b""


def refused(result):
    """Whether OpenSSL rejected the context-string parameter, as it does one over 255 bytes."""
    return result.returncode == 1 and b"too small buffer" in result.stderr


def flip(data, rng):
    """data with one bit, drawn uniformly, flipped; one byte for empty data."""
    if not data:
        return b"\x00"
    i = rng.randrange(8 * len(data))
    out = bytearray(data)
    out[i // 8] ^= 1 << (i % 8)
    return bytes(out)


def write(path, data):
    with open(path, "wb") as f:
        f.write(data)
    return path


class OpenSSL:
    """OpenSSL's side, with its files in one directory."""

    def __init__(self, ps, directory):
        self.ps, self.directory = ps, directory
        self.msg, self.sig = os.path.join(directory, "m"), os.path.join(directory, "s")

    def key(self, xi):
        """OpenSSL's key from ξ: its file, verification key, signing key and SPKI prefix."""
        pem = os.path.join(self.directory, "k.pem")
        openssl("genpkey", "-algorithm", f"ML-DSA-{self.ps}", "-pkeyopt", f"hexseed:{xi.hex()}", "-out", pem)
        text = openssl("pkey", "-in", pem, "-text", "-noout").decode()
        fields = {name: bytes.fromhex(re.sub(r"[\s:]", "", body))
                  for name, body in re.findall(r"^(\w+):\n((?:[ \t]+[0-9a-f:]+\n)+)", text, re.M)}
        der = openssl("pkey", "-in", pem, "-pubout", "-outform", "DER")
        pk_size = SIZES[self.ps][0]
        if der[-pk_size:] != fields["pub"]:
            raise SystemExit("FAIL openssl: its DER and text verification keys differ")
        return pem, fields["pub"], fields["priv"], der[:-pk_size]

    def sign(self, pem, msg, ctx, rnd):
        """OpenSSL's signature; "refused" if it rejects the context's length; None otherwise."""
        args = ["dgst", "-sign", pem, "-out", self.sig]
        args += ["-sigopt", "deterministic:1"] if rnd == ZERO_RND else ["-sigopt", f"hextest-entropy:{rnd.hex()}"]
        if ctx:
            args += ["-sigopt", f"hexcontext-string:{ctx.hex()}"]
        if os.path.exists(self.sig):
            os.remove(self.sig)
        result = run_openssl(*args, write(self.msg, msg))
        if refused(result):
            return "refused"
        if result.returncode != 0:
            return None
        with open(self.sig, "rb") as f:
            return f.read()

    def verify(self, spki, msg, ctx, sig):
        """"valid", "invalid" (Verification failure), "refused" (the context's length) or "error"."""
        args = ["dgst", "-verify", write(os.path.join(self.directory, "p.der"), spki), "-keyform", "DER",
                "-signature", write(self.sig, sig)]
        if ctx:
            args += ["-sigopt", f"hexcontext-string:{ctx.hex()}"]
        result = run_openssl(*args, write(self.msg, msg))
        if result.returncode == 0 and result.stdout.strip() == b"Verified OK":
            return "valid"
        if result.returncode == 1 and result.stdout.strip() == b"Verification failure":
            return "invalid"
        return "refused" if refused(result) else "error"


def check(binary, ps, count, rng, directory, failures):
    ossl = OpenSSL(ps, directory)
    checks, failed, empty_messages, longest_contexts = 0, 0, 0, 0

    def expect(name, ok):
        nonlocal checks, failed
        checks += 1
        if not ok:
            failed += 1
            failures.append(f"ML-DSA-{ps} {name}")

    for r in range(count):
        length = LENGTHS[r % len(LENGTHS)]
        msg = rng.randbytes(rng.randrange(8193) if length is None else length)
        ctx = rng.randbytes((255, 1, rng.randrange(2, 255))[r % 3])
        rnd, long_ctx = rng.randbytes(32), rng.randbytes(256)
        xi = rng.randbytes(32)
        empty_messages += not msg
        longest_contexts += len(ctx) == 255

        pem, o_pk, o_sk, spki_prefix = ossl.key(xi)
        pk_hex, sk_hex = (drive(binary, [f"keygen {ps} {xi.hex()}"])[0].split(" ") + ["", ""])[:2]
        expect(f"round {r}: verification keys from ξ equal", pk_hex == o_pk.hex())
        expect(f"round {r}: signing keys from ξ equal", sk_hex == o_sk.hex())
        spki = spki_prefix + unhex(pk_hex)

        kinds = (("deterministic, empty context", b"", ZERO_RND),
                 ("deterministic, with a context", ctx, ZERO_RND),
                 ("hedged", ctx, rnd))
        ours = [unhex(s) for s in drive(binary, [f"sign {ps} {sk_hex} {msg.hex()} {c.hex()} {n.hex()}"
                                                 for _, c, n in kinds])]
        theirs = [ossl.sign(pem, msg, c, n) for _, c, n in kinds]
        theirs = [s if isinstance(s, bytes) else b"" for s in theirs]
        verdicts = drive(binary, [f"verify {ps} {pk_hex} {msg.hex()} {c.hex()} {s.hex()}"
                                  for (_, c, _), s in zip(kinds, theirs)])
        for (kind, c, _), mine, its, verdict in zip(kinds, ours, theirs, verdicts):
            expect(f"round {r}: {kind} signatures equal", len(mine) == SIZES[ps][2] and mine == its)
            expect(f"round {r}: driver verifies OpenSSL's {kind} signature", verdict == "valid")
            expect(f"round {r}: OpenSSL verifies the driver's {kind} signature",
                   ossl.verify(spki, msg, c, mine) == "valid")

        sig = ours[1]
        bad_sig, bad_msg, bad_ctx = flip(sig, rng), flip(msg, rng), flip(ctx, rng)
        tampered = (("signature", msg, ctx, bad_sig),
                    ("message", bad_msg, ctx, sig),
                    ("context", msg, bad_ctx, sig))
        verdicts = drive(binary, [f"verify {ps} {pk_hex} {m.hex()} {c.hex()} {s.hex()}" for _, m, c, s in tampered])
        for (part, m, c, s), verdict in zip(tampered, verdicts):
            expect(f"round {r}: driver rejects a changed {part}", verdict == "invalid")
            expect(f"round {r}: OpenSSL rejects a changed {part}", ossl.verify(spki, m, c, s) == "invalid")

        answers = drive(binary, [f"sign {ps} {sk_hex} {msg.hex()} {long_ctx.hex()} {ZERO_RND.hex()}",
                                 f"verify {ps} {pk_hex} {msg.hex()} {long_ctx.hex()} {sig.hex()}"])
        expect(f"round {r}: driver refuses to sign with a 256-byte context",
               answers[0] == "error ContextTooLongError")
        expect(f"round {r}: driver refuses to verify with a 256-byte context", answers[1] == "invalid")
        expect(f"round {r}: OpenSSL refuses to sign with a 256-byte context",
               ossl.sign(pem, msg, long_ctx, ZERO_RND) == "refused")
        expect(f"round {r}: OpenSSL refuses to verify with a 256-byte context",
               ossl.verify(spki, msg, long_ctx, sig) == "refused")

    # The corpus: every round ran every check, and the rounds reached the edges.
    if checks != CHECKS_PER_ROUND * count:
        failures.append(f"ML-DSA-{ps} corpus: {checks} checks, not {CHECKS_PER_ROUND * count}")
    if not empty_messages or not longest_contexts:
        failures.append(f"ML-DSA-{ps} corpus: {empty_messages} empty messages, {longest_contexts} 255-byte contexts")
    return checks, failed


def main():
    binary = sys.argv[1]
    count = int(sys.argv[2]) if len(sys.argv) > 2 else 25
    seed = int(sys.argv[3]) if len(sys.argv) > 3 else 1
    if count < 1:
        raise SystemExit("FAIL corpus: COUNT must be at least 1")
    rng = random.Random(seed)
    failures = []
    with tempfile.TemporaryDirectory() as directory:
        results = [check(binary, ps, count, rng, directory, failures) for ps in (65, 87)]
    checks, failed = sum(c for c, _ in results), sum(f for _, f in results)
    for f in failures[:10]:
        print("FAIL", f)
    version = " ".join(openssl("version").decode().split()[:2])
    print(f"ML-DSA-65 and ML-DSA-87 with {version}: {checks - failed} of {checks} interoperability "
          f"checks passed ({count} rounds a set, seed {seed}: keys from the same seed; deterministic "
          f"signatures with and without a context, and hedged ones, byte for byte; each side verifying "
          f"the other's; a changed signature, message or context; a 256-byte context)")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
