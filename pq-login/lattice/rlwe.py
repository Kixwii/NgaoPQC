"""A toy Ring-LWE key encapsulation mechanism (KEM), in the shape of Kyber / ML-KEM.

Public ring element a (derived from a seed). Secret s and error e are small polynomials.
    public key   t = a*s + e
    encrypt(m):  u = a*r + e1,   v = t*r + e2 + encode(m)        (r, e1, e2 small)
    decrypt:     v - s*u = encode(m) + (e*r + e2 - s*e1)         the bracket is small noise

The KEM wrapper (Fujisaki-Okamoto style) makes encapsulation deterministic from a random
message m, and decapsulation re-encrypts m to check the ciphertext. A tampered ciphertext
then yields an unrelated key instead of an error ("implicit rejection"), which closes the
attacks that bare Regev-style encryption allows against adaptive attackers.

Differences from real ML-KEM, all deliberate: one ring element, not a 3x3 matrix of them (so
this is Ring-LWE, not Module-LWE); schoolbook multiplication, not the NTT; no ciphertext
compression; SHA3/SHAKE used loosely rather than exactly as FIPS 203 specifies. It does not
interoperate with ML-KEM and has not been reviewed. Use it to learn, never to protect data.
"""
from __future__ import annotations

import hashlib
import hmac
import os

from . import ring
from .ring import N, Q

ETA = 2
HALF_Q = (Q + 1) // 2  # 1665: the encoding of a 1 bit


def _h(*parts: bytes) -> bytes:
    return hashlib.sha3_256(b"".join(parts)).digest()


def _g(*parts: bytes) -> tuple[bytes, bytes]:
    out = hashlib.sha3_512(b"".join(parts)).digest()
    return out[:32], out[32:]


def encode_message(m: bytes):
    if len(m) != 32:
        raise ValueError("message must be 32 bytes")
    return [HALF_Q * ((m[i // 8] >> (i % 8)) & 1) for i in range(N)]


def decode_message(poly) -> bytes:
    out = bytearray(32)
    for i, c in enumerate(poly):
        # closer to q/2 than to 0 (mod q) means the bit was 1
        if Q // 4 < c % Q < 3 * Q // 4 + 1:
            out[i // 8] |= 1 << (i % 8)
    return bytes(out)


# ---- the public-key encryption core ---------------------------------------------------------

def keygen(seed: bytes | None = None):
    """Returns (public_key, secret_key) as bytes."""
    seed = seed or os.urandom(32)
    rho, sigma = _g(seed)
    a = ring.sample_uniform(rho, 0)
    s = ring.sample_cbd(sigma, 0, ETA)
    e = ring.sample_cbd(sigma, 1, ETA)
    t = ring.add(ring.mul(a, s), e)
    pk = rho + ring.to_bytes(t)
    z = os.urandom(32)  # secret value used to reject bad ciphertexts
    sk = ring.to_bytes(s) + pk + z
    return pk, sk


def _split_pk(pk: bytes):
    if len(pk) != 32 + 2 * N:
        raise ValueError("bad public key length")
    return pk[:32], ring.from_bytes(pk[32:])


def _pke_encrypt(pk: bytes, m: bytes, coins: bytes) -> bytes:
    rho, t = _split_pk(pk)
    a = ring.sample_uniform(rho, 0)
    r = ring.sample_cbd(coins, 0, ETA)
    e1 = ring.sample_cbd(coins, 1, ETA)
    e2 = ring.sample_cbd(coins, 2, ETA)
    u = ring.add(ring.mul(a, r), e1)
    v = ring.add(ring.add(ring.mul(t, r), e2), encode_message(m))
    return ring.to_bytes(u) + ring.to_bytes(v)


def _split_ct(ct: bytes):
    if len(ct) != 4 * N:
        raise ValueError("bad ciphertext length")
    return ring.from_bytes(ct[:2 * N]), ring.from_bytes(ct[2 * N:])


def _noisy_message(sk: bytes, ct: bytes):
    s = ring.from_bytes(sk[:2 * N])
    u, v = _split_ct(ct)
    return ring.sub(v, ring.mul(s, u))


def _pke_decrypt(sk: bytes, ct: bytes) -> bytes:
    return decode_message(_noisy_message(sk, ct))


def max_noise(sk: bytes, ct: bytes, m: bytes) -> int:
    """Largest distance between the decrypted polynomial and the clean encoding of m.

    Decryption is correct while this stays below q/4 = 832. It is typically around 100.
    """
    clean = encode_message(m)
    noisy = _noisy_message(sk, ct)
    return max(abs(ring.centered(x - y)) for x, y in zip(noisy, clean))


# ---- the KEM -------------------------------------------------------------------------------

def encaps(pk: bytes, m: bytes | None = None):
    """Returns (ciphertext, shared_secret). `m` is only passed in by tests."""
    m = m or os.urandom(32)
    k_bar, coins = _g(m, _h(pk))
    ct = _pke_encrypt(pk, m, coins)
    return ct, _h(k_bar, _h(ct))


def decaps(sk: bytes, ct: bytes) -> bytes:
    s_bytes, pk, z = sk[:2 * N], sk[2 * N:2 * N + 32 + 2 * N], sk[-32:]
    m = _pke_decrypt(sk, ct)
    k_bar, coins = _g(m, _h(pk))
    if hmac.compare_digest(_pke_encrypt(pk, m, coins), ct):
        return _h(k_bar, _h(ct))
    return _h(z, _h(ct))  # implicit rejection: an unrelated, unguessable key