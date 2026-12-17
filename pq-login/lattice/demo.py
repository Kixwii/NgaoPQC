"""Run: python -m lattice.demo"""
import random
import time

from . import lwe, rlwe


def main():
    rng = random.Random(7)
    print("== 1. LWE bit encryption (toy: n=16, q=3329) ==")
    pk, sk = lwe.keygen(rng=rng)
    bits = [1, 0, 1, 1, 0, 0, 1, 0]
    cts = lwe.encrypt_bits(pk, bits, rng=rng)
    print("plaintext bits :", bits)
    print("decrypted bits :", lwe.decrypt_bits(sk, cts))
    print("noise left over (centred; ~0 means bit 0, ~1664 means bit 1):",
          [lwe.decrypt_noise(sk, c) for c in cts])

    print("\n== 2. Why the error matters ==")
    p = lwe.Params(n=4, m=12, q=3329, eta=0)
    A = [[rng.randrange(p.q) for _ in range(p.n)] for _ in range(p.m)]
    s = [rng.randrange(p.q) for _ in range(p.n)]
    b = [sum(a * x for a, x in zip(row, s)) % p.q for row in A]
    print("without error, Gaussian elimination recovers s:", lwe.solve_noiseless(A, b, p.q) == s)
    q, n = 31, 3
    A = [[rng.randrange(q) for _ in range(n)] for _ in range(6)]
    s = [rng.randrange(q) for _ in range(n)]
    b = [(sum(a * x for a, x in zip(r, s)) + rng.randint(-1, 1)) % q for r in A]
    t0 = time.perf_counter()
    found = lwe.brute_force(A, b, q, 1)
    print(f"with error, brute force tries {q**n} secrets ({time.perf_counter()-t0:.2f}s); s found: {s in found}")
    print(f"   at n=16, q=3329 that would be 3329**16 = {3329**16:.2e} secrets")

    print("\n== 3. Ring-LWE KEM (n=256, q=3329) ==")
    t0 = time.perf_counter()
    pk, sk = rlwe.keygen()
    ct, k1 = rlwe.encaps(pk)
    k2 = rlwe.decaps(sk, ct)
    print(f"keygen+encaps+decaps: {time.perf_counter()-t0:.2f}s, keys agree: {k1 == k2}")
    print(f"sizes: public key {len(pk)} B, ciphertext {len(ct)} B (ML-KEM-768: 1184 B and 1088 B)")
    m = bytes(range(32))
    ct2, _ = rlwe.encaps(pk, m)
    print(f"noise margin: worst coefficient noise {rlwe.max_noise(sk, ct2, m)} of 832 allowed")
    bad = bytearray(ct); bad[10] ^= 1
    print("tampered ciphertext gives an unrelated key:", rlwe.decaps(sk, bytes(bad)) != k1)


if __name__ == "__main__":
    main()