"""Arithmetic in the ring R_q = Z_q[x] / (x^n + 1), the setting of Ring-LWE and ML-KEM.

A polynomial is a list of n coefficients mod q. Multiplication wraps around with a sign flip,
because x^n = -1 in this ring ("negacyclic"). Schoolbook multiplication is O(n^2), slow but
obvious; real implementations use the NTT to get O(n log n).
"""
from __future__ import annotations

import hashlib

N = 256
Q = 3329  # the ML-KEM modulus; 3329 = 13*256 + 1


def add(a, b, q=Q):
    return [(x + y) % q for x, y in zip(a, b)]


def sub(a, b, q=Q):
    return [(x - y) % q for x, y in zip(a, b)]


def mul(a, b, q=Q):
    n = len(a)
    out = [0] * n
    for i, ai in enumerate(a):
        if ai == 0:
            continue
        for j, bj in enumerate(b):
            k = i + j
            if k < n:
                out[k] += ai * bj
            else:
                out[k - n] -= ai * bj  # x^n = -1
    return [c % q for c in out]


def sample_uniform(seed: bytes, nonce: int, n=N, q=Q):
    """Uniform coefficients from SHAKE-256 by rejection sampling (no modulo bias)."""
    limit = (65536 // q) * q
    out, length = [], 4 * n
    while True:
        stream = hashlib.shake_256(seed + bytes([nonce])).digest(length)
        out = []
        for i in range(0, len(stream), 2):
            v = stream[i] | (stream[i + 1] << 8)
            if v < limit:
                out.append(v % q)
                if len(out) == n:
                    return out
        length *= 2


def sample_cbd(seed: bytes, nonce: int, eta=2, n=N, q=Q):
    """Centered binomial: each coefficient is (sum of eta bits) - (sum of eta other bits).

    Small values in [-eta, eta], concentrated near 0. This is the 'small error / small secret'
    distribution used by Kyber and ML-KEM.
    """
    stream = hashlib.shake_256(seed + bytes([nonce])).digest((2 * eta * n + 7) // 8)
    bits = [(stream[i // 8] >> (i % 8)) & 1 for i in range(2 * eta * n)]
    return [(sum(bits[2 * eta * i:2 * eta * i + eta]) - sum(bits[2 * eta * i + eta:2 * eta * (i + 1)])) % q
            for i in range(n)]


def centered(x, q=Q):
    x %= q
    return x - q if x > q // 2 else x


def to_bytes(poly):
    return b"".join(c.to_bytes(2, "little") for c in poly)


def from_bytes(data: bytes, n=N, q=Q):
    if len(data) != 2 * n:
        raise ValueError("wrong length")
    poly = [int.from_bytes(data[i:i + 2], "little") for i in range(0, len(data), 2)]
    if any(c >= q for c in poly):
        raise ValueError("coefficient out of range")
    return poly