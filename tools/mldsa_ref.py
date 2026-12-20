"""A reference ML-DSA (FIPS 204, August 2024) in Python, on hashlib's SHAKE.

tools/antt_kats_204.py uses it to find the values at which it cuts the twin's whole functions
(docs/SPEC-REVIEW.md, "Whole functions, joined"). Nothing rests on it: AnTT checks every value
that it gives against the twin, and the known answers come from the vectors.
"""

import hashlib

Q = 8380417
ZETA = 1753
D = 13

PARAMS = {
    44: dict(name="ML_DSA_44", k=4, l=4, eta=2, tau=39, lam=128, g1=2 ** 17, g2=(Q - 1) // 88, omega=80),
    65: dict(name="ML_DSA_65", k=6, l=5, eta=4, tau=49, lam=192, g1=2 ** 19, g2=(Q - 1) // 32, omega=55),
    87: dict(name="ML_DSA_87", k=8, l=7, eta=2, tau=60, lam=256, g1=2 ** 19, g2=(Q - 1) // 32, omega=75),
}
for _p in PARAMS.values():
    _p["beta"] = _p["tau"] * _p["eta"]


def bitlen(a):
    return a.bit_length()


def H(data, n):
    return list(hashlib.shake_256(bytes(data)).digest(n))


def G(data, n):
    return list(hashlib.shake_128(bytes(data)).digest(n))


def integer_to_bytes(x, a):
    return [(x >> (8 * i)) & 255 for i in range(a)]


def bytes_to_bits(z):
    return [(x >> j) & 1 for x in z for j in range(8)]


def bits_to_bytes(y):
    out = [0] * ((len(y) + 7) // 8)
    for i, b in enumerate(y):
        out[i // 8] += b << (i % 8)
    return out


def coeff_from_three_bytes(b0, b1, b2):
    if b2 > 127:
        b2 -= 128
    z = (b2 << 16) + (b1 << 8) + b0
    return z if z < Q else None


def coeff_from_half_byte(eta, b):
    if eta == 2 and b < 15:
        return (2 - b % 5) % Q
    if eta == 4 and b < 9:
        return (4 - b) % Q
    return None


def simple_bit_pack(w, b):
    c = bitlen(b)
    return bits_to_bytes([(x >> j) & 1 for x in w for j in range(c)])


def bit_pack(w, a, b):
    c = bitlen(a + b)
    return bits_to_bytes([(((b - x) % Q) >> j) & 1 for x in w for j in range(c)])


def simple_bit_unpack(v, b):
    c = bitlen(b)
    z = bytes_to_bits(v)
    return [sum(z[i * c + j] << j for j in range(c)) for i in range(256)]


def bit_unpack(v, a, b):
    c = bitlen(a + b)
    z = bytes_to_bits(v)
    return [(b - sum(z[i * c + j] << j for j in range(c))) % Q for i in range(256)]


def hint_bit_pack(p, h):
    omega, k = p["omega"], p["k"]
    y = [0] * (omega + k)
    index = 0
    for i in range(k):
        for j in range(256):
            if h[i][j] != 0:
                y[index] = j
                index += 1
        y[omega + i] = index
    return y


def hint_bit_unpack(p, y):
    omega, k = p["omega"], p["k"]
    h = [[0] * 256 for _ in range(k)]
    index = 0
    for i in range(k):
        if y[omega + i] < index or y[omega + i] > omega:
            return None
        first = index
        while index < y[omega + i]:
            if index > first and y[index - 1] >= y[index]:
                return None
            h[i][y[index]] = 1
            index += 1
    for i in range(index, omega):
        if y[i] != 0:
            return None
    return h


def pk_encode(p, rho, t1):
    return list(rho) + sum((simple_bit_pack(t1[i], 2 ** (bitlen(Q - 1) - D) - 1) for i in range(p["k"])), [])


def pk_decode(p, pk):
    n = 32 * (bitlen(Q - 1) - D)
    return list(pk[:32]), [simple_bit_unpack(pk[32 + n * i:32 + n * (i + 1)], 2 ** (bitlen(Q - 1) - D) - 1)
                           for i in range(p["k"])]


def sk_encode(p, rho, K, tr, s1, s2, t0):
    eta = p["eta"]
    out = list(rho) + list(K) + list(tr)
    for f in s1:
        out += bit_pack(f, eta, eta)
    for f in s2:
        out += bit_pack(f, eta, eta)
    for f in t0:
        out += bit_pack(f, 2 ** (D - 1) - 1, 2 ** (D - 1))
    return out


def sk_decode(p, sk):
    eta, k, l = p["eta"], p["k"], p["l"]
    n = 32 * bitlen(2 * eta)
    o2 = 128 + n * l
    o3 = o2 + n * k
    s1 = [bit_unpack(sk[128 + n * i:128 + n * (i + 1)], eta, eta) for i in range(l)]
    s2 = [bit_unpack(sk[o2 + n * i:o2 + n * (i + 1)], eta, eta) for i in range(k)]
    t0 = [bit_unpack(sk[o3 + 32 * D * i:o3 + 32 * D * (i + 1)], 2 ** (D - 1) - 1, 2 ** (D - 1)) for i in range(k)]
    return list(sk[:32]), list(sk[32:64]), list(sk[64:128]), s1, s2, t0


def sig_encode(p, c_tilde, z, h):
    out = list(c_tilde)
    for f in z:
        out += bit_pack(f, p["g1"] - 1, p["g1"])
    return out + hint_bit_pack(p, h)


def sig_decode(p, sig):
    n = 32 * (1 + bitlen(p["g1"] - 1))
    c = p["lam"] // 4
    z = [bit_unpack(sig[c + n * i:c + n * (i + 1)], p["g1"] - 1, p["g1"]) for i in range(p["l"])]
    return list(sig[:c]), z, hint_bit_unpack(p, list(sig[c + n * p["l"]:c + n * p["l"] + p["omega"] + p["k"]]))


def w1_encode(p, w1):
    return sum((simple_bit_pack(f, (Q - 1) // (2 * p["g2"]) - 1) for f in w1), [])


def sample_in_ball(p, rho, stats=None):
    tau = p["tau"]
    stream = hashlib.shake_256(bytes(rho)).digest(8 + 4096)
    pos = 8
    h = bytes_to_bits(stream[:8])
    c = [0] * 256
    for i in range(256 - tau, 256):
        j = stream[pos]
        pos += 1
        while j > i:
            j = stream[pos]
            pos += 1
        c[i] = c[j]
        c[j] = Q - 1 if h[i + tau - 256] else 1
    if stats is not None:
        stats["bytes"] = pos
    return c


def rej_ntt_poly(rho, stats=None):
    stream = hashlib.shake_128(bytes(rho)).digest(168 * 20)
    a, pos = [], 0
    while len(a) < 256:
        v = coeff_from_three_bytes(*stream[pos:pos + 3])
        pos += 3
        if v is not None:
            a.append(v)
    if stats is not None:
        stats["bytes"] = pos
    return a


def rej_bounded_poly(p, rho, stats=None):
    stream = hashlib.shake_256(bytes(rho)).digest(136 * 20)
    a, pos = [], 0
    while len(a) < 256:
        z = stream[pos]
        pos += 1
        z0, z1 = coeff_from_half_byte(p["eta"], z % 16), coeff_from_half_byte(p["eta"], z // 16)
        if z0 is not None:
            a.append(z0)
        if z1 is not None and len(a) < 256:
            a.append(z1)
    if stats is not None:
        stats["bytes"] = pos
    return a


def expand_a(p, rho):
    return [[rej_ntt_poly(list(rho) + [s, r]) for s in range(p["l"])] for r in range(p["k"])]


def expand_s(p, rho):
    l, k = p["l"], p["k"]
    return ([rej_bounded_poly(p, list(rho) + integer_to_bytes(r, 2)) for r in range(l)],
            [rej_bounded_poly(p, list(rho) + integer_to_bytes(r + l, 2)) for r in range(k)])


def expand_mask(p, rho, mu):
    c = 1 + bitlen(p["g1"] - 1)
    return [bit_unpack(H(list(rho) + integer_to_bytes(mu + r, 2), 32 * c), p["g1"] - 1, p["g1"]) for r in range(p["l"])]


def power2round(r):
    rp = r % Q
    m = rp % (1 << D)
    if m <= 1 << (D - 1):
        return (rp - m) >> D, m
    return (rp - m + (1 << D)) >> D, (m - (1 << D)) % Q


def decompose(p, r):
    a = 2 * p["g2"]
    rp = r % Q
    m = rp % a
    r0 = m if m <= a // 2 else m - a
    if rp - r0 == Q - 1:
        return 0, (r0 - 1) % Q
    return (rp - r0) // a, r0 % Q


def high_bits(p, r):
    return decompose(p, r)[0]


def low_bits(p, r):
    return decompose(p, r)[1]


def make_hint(p, z, r):
    return int(high_bits(p, r) != high_bits(p, (r + z) % Q))


def use_hint(p, h, r):
    m = (Q - 1) // (2 * p["g2"])
    r1, r0 = decompose(p, r)
    if h == 1 and 0 < r0 <= (Q - 1) // 2:
        return (r1 + 1) % m
    if h == 1:
        return (r1 - 1) % m
    return r1


def bitrev8(m):
    return int(format(m, "08b")[::-1], 2)


def zetas(m):
    return pow(ZETA, bitrev8(m), Q)


def ntt(w):
    w, m, ln = list(w), 0, 128
    while ln >= 1:
        start = 0
        while start < 256:
            m += 1
            z = zetas(m)
            for j in range(start, start + ln):
                t = z * w[j + ln] % Q
                w[j + ln] = (w[j] - t) % Q
                w[j] = (w[j] + t) % Q
            start += 2 * ln
        ln //= 2
    return w


def ntt_inv(w):
    w, m, ln = list(w), 256, 1
    while ln < 256:
        start = 0
        while start < 256:
            m -= 1
            z = -zetas(m) % Q
            for j in range(start, start + ln):
                t = w[j]
                w[j] = (t + w[j + ln]) % Q
                w[j + ln] = (t - w[j + ln]) % Q
                w[j + ln] = z * w[j + ln] % Q
            start += 2 * ln
        ln *= 2
    return [8347681 * x % Q for x in w]


def mul(a, b):
    return [x * y % Q for x, y in zip(a, b)]


def add(a, b):
    return [(x + y) % Q for x, y in zip(a, b)]


def sub(a, b):
    return [(x - y) % Q for x, y in zip(a, b)]


def mat_vec(A, v):
    out = []
    for row in A:
        acc = [0] * 256
        for a, x in zip(row, v):
            acc = add(acc, mul(a, x))
        out.append(acc)
    return out


def abs_q(x):
    r = x % Q
    return r if r <= (Q - 1) // 2 else Q - r


def norm(v):
    return max((abs_q(x) for f in v for x in f), default=0)


def keygen_internal(p, xi, trace=None):
    k, l = p["k"], p["l"]
    seeds = H(list(xi) + [k, l], 128)
    rho, rho1, K = seeds[:32], seeds[32:96], seeds[96:]
    A = expand_a(p, rho)
    s1, s2 = expand_s(p, rho1)
    t = [add(ntt_inv(f), g) for f, g in zip(mat_vec(A, [ntt(f) for f in s1]), s2)]
    t1 = [[power2round(c)[0] for c in f] for f in t]
    t0 = [[power2round(c)[1] for c in f] for f in t]
    pk = pk_encode(p, rho, t1)
    tr = H(pk, 64)
    sk = sk_encode(p, rho, K, tr, s1, s2, t0)
    if trace is not None:
        trace.update(seeds=seeds, rho=rho, rho1=rho1, K=K, A=A, s1=s1, s2=s2, t=t, t1=t1, t0=t0, pk=pk, tr=tr, sk=sk)
    return pk, sk


def sign_attempt(p, A, s1h, s2h, t0h, mu, rho2, kappa, trace=None):
    k, l = p["k"], p["l"]
    y = expand_mask(p, rho2, kappa)
    w = [ntt_inv(f) for f in mat_vec(A, [ntt(f) for f in y])]
    w1 = [[high_bits(p, c) for c in f] for f in w]
    w1e = w1_encode(p, w1)
    c_tilde = H(list(mu) + w1e, p["lam"] // 4)
    c = sample_in_ball(p, c_tilde)
    ch = ntt(c)
    cs1 = [ntt_inv(mul(ch, f)) for f in s1h]
    cs2 = [ntt_inv(mul(ch, f)) for f in s2h]
    z = [add(a, b) for a, b in zip(y, cs1)]
    wcs2 = [sub(a, b) for a, b in zip(w, cs2)]
    r0 = [[low_bits(p, c) for c in f] for f in wcs2]
    out = None
    reason = None
    ct0 = h = None
    if norm(z) >= p["g1"] - p["beta"]:
        reason = "z"
    elif norm(r0) >= p["g2"] - p["beta"]:
        reason = "r0"
    else:
        ct0 = [ntt_inv(mul(ch, f)) for f in t0h]
        h = [[make_hint(p, (-a) % Q, b) for a, b in zip(f, g)] for f, g in zip(ct0, [add(a, b) for a, b in zip(wcs2, ct0)])]
        if norm(ct0) >= p["g2"]:
            reason = "ct0"
        elif sum(map(sum, h)) > p["omega"]:
            reason = "h"
        else:
            out = (c_tilde, z, h)
    if trace is not None:
        trace.update(y=y, w=w, w1=w1, w1e=w1e, c_tilde=c_tilde, c=c, z=z, r0=r0, ct0=ct0, h=h, reason=reason)
    return out


def sign_internal(p, sk, mprime_bytes, rnd, trace=None):
    """mprime_bytes: M′ as bytes (every M′ of the vectors used is a whole number of bytes)."""
    rho, K, tr, s1, s2, t0 = sk_decode(p, sk)
    s1h, s2h, t0h = [ntt(f) for f in s1], [ntt(f) for f in s2], [ntt(f) for f in t0]
    A = expand_a(p, rho)
    mu = H(list(tr) + list(mprime_bytes), 64)
    rho2 = H(list(K) + list(rnd) + mu, 64)
    kappa = 0
    attempts = []
    while True:
        t = {}
        r = sign_attempt(p, A, s1h, s2h, t0h, mu, rho2, kappa, t)
        t["kappa"] = kappa
        attempts.append(t)
        if r is not None:
            break
        kappa += p["l"]
    if trace is not None:
        trace.update(rho=rho, K=K, tr=tr, s1=s1, s2=s2, t0=t0, s1h=s1h, s2h=s2h, t0h=t0h, A=A, mu=mu, rho2=rho2,
                     attempts=attempts)
    return sig_encode(p, *r)


def verify_internal(p, pk, mprime_bytes, sig, trace=None):
    k, l = p["k"], p["l"]
    if len(pk) != 32 + 32 * k * (bitlen(Q - 1) - D) or \
            len(sig) != p["lam"] // 4 + l * 32 * (1 + bitlen(p["g1"] - 1)) + p["omega"] + k:
        return False
    rho, t1 = pk_decode(p, pk)
    c_tilde, z, h = sig_decode(p, sig)
    if h is None:
        return False
    A = expand_a(p, rho)
    tr = H(pk, 64)
    mu = H(list(tr) + list(mprime_bytes), 64)
    c = sample_in_ball(p, c_tilde)
    ch = ntt(c)
    az = mat_vec(A, [ntt(f) for f in z])
    ct1 = [mul(ch, ntt([x * (1 << D) % Q for x in f])) for f in t1]
    w_approx = [ntt_inv(sub(a, b)) for a, b in zip(az, ct1)]
    w1 = [[use_hint(p, hh, r) for hh, r in zip(f, g)] for f, g in zip(h, w_approx)]
    w1e = w1_encode(p, w1)
    c_tilde2 = H(list(mu) + w1e, p["lam"] // 4)
    if trace is not None:
        trace.update(rho=rho, t1=t1, c_tilde=c_tilde, z=z, h=h, A=A, tr=tr, mu=mu, c=c, w_approx=w_approx, w1=w1,
                     w1e=w1e, c_tilde2=c_tilde2, norm_ok=norm(z) < p["g1"] - p["beta"])
    return norm(z) < p["g1"] - p["beta"] and c_tilde == c_tilde2


def format_message(ctx, msg):
    """M′ = 0 ‖ |ctx| ‖ ctx ‖ M, as bytes, for a message of whole bytes."""
    return [0, len(ctx)] + list(ctx) + list(msg)
