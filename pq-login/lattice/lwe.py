"""Regev-style public-key encryption of single bits from plain Learning With Errors.

Secret s in Z_q^n. Public key: a random matrix A (m x n) and b = A s + e (mod q), where every
entry of e is tiny. Without e, s falls out of linear algebra (see solve_noiseless). With e, no
efficient algorithm is known, even on a quantum computer; that is the hardness assumption.

Encrypt a bit: add up a random subset of the rows of (A, b), then add bit * floor(q/2) to the
sum of the b-entries. Decrypt: remove <u, s>; what is left is the bit times q/2 plus a small
noise term, so round to whichever of 0 or q/2 is nearer.

Parameters here are tiny so you can print and read everything. They give no security.
"""
from __future__ import annotations

import itertools
import random
from dataclasses import dataclass


@dataclass(frozen=True)
class Params:
    n: int      # secret length
    m: int      # number of samples (rows of A)
    q: int      # modulus (prime, so every nonzero number has an inverse)
    eta: int    # errors are uniform in [-eta, eta]

    def __post_init__(self):
        # Worst case the noise adds up to m * eta. Decryption needs that below q/4.
        if self.m * self.eta >= self.q // 4:
            raise ValueError("noise could exceed q/4: decryption would be unreliable")


TOY = Params(n=16, m=48, q=3329, eta=2)


def centered(x: int, q: int) -> int:
    """Represent x mod q in (-q/2, q/2]."""
    x %= q
    return x - q if x > q // 2 else x


def keygen(p: Params = TOY, rng: random.Random | None = None):
    rng = rng or random.SystemRandom()
    s = [rng.randrange(p.q) for _ in range(p.n)]
    A = [[rng.randrange(p.q) for _ in range(p.n)] for _ in range(p.m)]
    e = [rng.randint(-p.eta, p.eta) for _ in range(p.m)]
    b = [(sum(a * x for a, x in zip(row, s)) + err) % p.q for row, err in zip(A, e)]
    return (A, b), s


def encrypt_bit(pk, bit: int, p: Params = TOY, rng: random.Random | None = None):
    if bit not in (0, 1):
        raise ValueError("bit must be 0 or 1")
    rng = rng or random.SystemRandom()
    A, b = pk
    subset = [i for i in range(p.m) if rng.getrandbits(1)]
    u = [sum(A[i][j] for i in subset) % p.q for j in range(p.n)]
    v = (sum(b[i] for i in subset) + bit * (p.q // 2)) % p.q
    return u, v


def decrypt_noise(sk, ct, p: Params = TOY) -> int:
    """v - <u, s>, centered. Equals bit*(q/2) + small noise."""
    u, v = ct
    return centered(v - sum(a * x for a, x in zip(u, sk)), p.q)


def decrypt_bit(sk, ct, p: Params = TOY) -> int:
    d = decrypt_noise(sk, ct, p)
    return 1 if abs(d) > p.q // 4 else 0


def encrypt_bits(pk, bits, p: Params = TOY, rng=None):
    return [encrypt_bit(pk, b, p, rng) for b in bits]


def decrypt_bits(sk, cts, p: Params = TOY):
    return [decrypt_bit(sk, c, p) for c in cts]


# ---- why the error term matters -------------------------------------------------------------

def solve_noiseless(A, b, q: int):
    """Gaussian elimination mod a prime q: recovers s from b = A s when there is NO error.

    This is the whole point of LWE: a few units of noise turn an easy linear-algebra problem
    into one nobody knows how to solve quickly.
    """
    n = len(A[0])
    rows = [list(r) + [bi] for r, bi in zip(A, b)]
    r = 0
    for col in range(n):
        pivot = next((i for i in range(r, len(rows)) if rows[i][col] % q), None)
        if pivot is None:
            raise ValueError("matrix does not determine the secret")
        rows[r], rows[pivot] = rows[pivot], rows[r]
        inv = pow(rows[r][col], -1, q)
        rows[r] = [(x * inv) % q for x in rows[r]]
        for i in range(len(rows)):
            if i != r and rows[i][col] % q:
                f = rows[i][col]
                rows[i] = [(x - f * y) % q for x, y in zip(rows[i], rows[r])]
        r += 1
    return [rows[i][n] for i in range(n)]


def brute_force(A, b, q: int, eta: int):
    """Try every secret. Feasible only for toy sizes like n=3, q=31. Returns all that fit."""
    n = len(A[0])
    found = []
    for s in itertools.product(range(q), repeat=n):
        if all(abs(centered(sum(a * x for a, x in zip(row, s)) - bi, q)) <= eta for row, bi in zip(A, b)):
            found.append(list(s))
    return found