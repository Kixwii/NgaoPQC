import random

import pytest

from lattice import lwe, ring, rlwe


# ---- plain LWE ------------------------------------------------------------------------------

def test_lwe_round_trip_many_bits():
    rng = random.Random(1)
    pk, sk = lwe.keygen(rng=rng)
    bits = [rng.getrandbits(1) for _ in range(300)]
    assert lwe.decrypt_bits(sk, lwe.encrypt_bits(pk, bits, rng=rng)) == bits


def test_lwe_noise_stays_inside_the_decoding_window():
    rng = random.Random(2)
    pk, sk = lwe.keygen(rng=rng)
    for bit in (0, 1):
        for _ in range(100):
            d = lwe.decrypt_noise(sk, lwe.encrypt_bit(pk, bit, rng=rng))
            expected = 0 if bit == 0 else lwe.TOY.q // 2
            assert abs(lwe.centered(d - expected, lwe.TOY.q)) <= lwe.TOY.m * lwe.TOY.eta


def test_lwe_wrong_key_does_not_decrypt():
    rng = random.Random(3)
    pk, _ = lwe.keygen(rng=rng)
    _, other_sk = lwe.keygen(rng=rng)
    bits = [rng.getrandbits(1) for _ in range(200)]
    wrong = lwe.decrypt_bits(other_sk, lwe.encrypt_bits(pk, bits, rng=rng))
    assert 60 < sum(a == b for a, b in zip(wrong, bits)) < 140  # about coin flips


def test_lwe_rejects_parameters_that_would_not_decrypt():
    with pytest.raises(ValueError):
        lwe.Params(n=16, m=1000, q=3329, eta=2)


def test_lwe_rejects_non_bit():
    pk, _ = lwe.keygen(rng=random.Random(4))
    with pytest.raises(ValueError):
        lwe.encrypt_bit(pk, 2)


def test_without_error_the_secret_is_recovered_by_linear_algebra():
    rng = random.Random(5)
    q, n = 3329, 6
    A = [[rng.randrange(q) for _ in range(n)] for _ in range(20)]
    s = [rng.randrange(q) for _ in range(n)]
    b = [sum(a * x for a, x in zip(row, s)) % q for row in A]
    assert lwe.solve_noiseless(A, b, q) == s


def test_the_same_attack_fails_once_error_is_added():
    rng = random.Random(6)
    q, n = 3329, 6
    A = [[rng.randrange(q) for _ in range(n)] for _ in range(20)]
    s = [rng.randrange(q) for _ in range(n)]
    b = [(sum(a * x for a, x in zip(row, s)) + rng.randint(-2, 2)) % q for row in A]
    try:
        guess = lwe.solve_noiseless(A, b, q)
    except ValueError:
        return
    assert guess != s


def test_brute_force_finds_the_secret_on_a_tiny_instance():
    rng = random.Random(7)
    q, n = 31, 3
    A = [[rng.randrange(q) for _ in range(n)] for _ in range(8)]
    s = [rng.randrange(q) for _ in range(n)]
    b = [(sum(a * x for a, x in zip(r, s)) + rng.randint(-1, 1)) % q for r in A]
    assert s in lwe.brute_force(A, b, q, 1)


# ---- ring arithmetic ------------------------------------------------------------------------

def test_x_to_the_n_is_minus_one():
    x = [0, 1] + [0] * (ring.N - 2)
    x_nm1 = [0] * (ring.N - 1) + [1]
    product = ring.mul(x, x_nm1)  # x * x^(n-1) = x^n = -1
    assert product == [ring.Q - 1] + [0] * (ring.N - 1)


def test_ring_multiplication_is_commutative_and_distributes():
    rng = random.Random(8)
    a, b, c = ([rng.randrange(ring.Q) for _ in range(ring.N)] for _ in range(3))
    assert ring.mul(a, b) == ring.mul(b, a)
    assert ring.mul(a, ring.add(b, c)) == ring.add(ring.mul(a, b), ring.mul(a, c))


def test_ring_multiplication_matches_a_slow_reference_on_small_n():
    rng = random.Random(9)
    n, q = 8, 17
    a = [rng.randrange(q) for _ in range(n)]
    b = [rng.randrange(q) for _ in range(n)]
    # reference: multiply as ordinary polynomials, then reduce modulo x^n + 1
    full = [0] * (2 * n - 1)
    for i in range(n):
        for j in range(n):
            full[i + j] += a[i] * b[j]
    ref = [(full[i] - (full[i + n] if i + n < len(full) else 0)) % q for i in range(n)]
    assert ring.mul(a, b, q) == ref


def test_cbd_samples_are_small_and_balanced():
    poly = ring.sample_cbd(b"seed", 0, eta=2)
    values = [ring.centered(c) for c in poly]
    assert all(-2 <= v <= 2 for v in values)
    assert abs(sum(values)) < 80  # mean near 0


def test_uniform_samples_are_in_range_and_deterministic():
    a = ring.sample_uniform(b"seed", 3)
    assert a == ring.sample_uniform(b"seed", 3)
    assert a != ring.sample_uniform(b"seed", 4)
    assert all(0 <= c < ring.Q for c in a)


def test_poly_bytes_round_trip_and_reject_bad_input():
    poly = ring.sample_uniform(b"x", 0)
    assert ring.from_bytes(ring.to_bytes(poly)) == poly
    with pytest.raises(ValueError):
        ring.from_bytes(b"\x00" * 10)
    with pytest.raises(ValueError):
        ring.from_bytes((ring.Q).to_bytes(2, "little") * ring.N)


# ---- Ring-LWE KEM ---------------------------------------------------------------------------

def test_kem_both_sides_agree_across_many_runs():
    pk, sk = rlwe.keygen()
    for _ in range(30):
        ct, k1 = rlwe.encaps(pk)
        assert rlwe.decaps(sk, ct) == k1
        assert len(k1) == 32


def test_kem_message_encoding_round_trips():
    m = bytes(range(32))
    assert rlwe.decode_message(rlwe.encode_message(m)) == m


def test_kem_noise_is_far_below_the_failure_threshold():
    pk, sk = rlwe.keygen()
    worst = 0
    for i in range(20):
        m = bytes([i]) * 32
        ct, _ = rlwe.encaps(pk, m)
        worst = max(worst, rlwe.max_noise(sk, ct, m))
    assert worst < rlwe.Q // 4 // 4  # under a quarter of the limit


def test_kem_tampered_ciphertext_gives_an_unrelated_key_not_an_error():
    pk, sk = rlwe.keygen()
    ct, k = rlwe.encaps(pk)
    keys = set()
    for pos in (0, 100, 600, 1000):
        bad = bytearray(ct)
        bad[pos] ^= 0x01
        other = rlwe.decaps(sk, bytes(bad))
        assert other != k
        keys.add(other)
    assert len(keys) == 4


def test_kem_wrong_secret_key_gives_a_different_key():
    pk, _ = rlwe.keygen()
    _, other_sk = rlwe.keygen()
    ct, k = rlwe.encaps(pk)
    assert rlwe.decaps(other_sk, ct) != k


def test_kem_encapsulation_is_deterministic_given_the_message():
    pk, _ = rlwe.keygen()
    m = b"\x42" * 32
    assert rlwe.encaps(pk, m) == rlwe.encaps(pk, m)


def test_kem_keys_and_ciphertexts_have_expected_sizes_and_validate_input():
    pk, sk = rlwe.keygen()
    ct, _ = rlwe.encaps(pk)
    assert (len(pk), len(ct)) == (544, 1024)
    with pytest.raises(ValueError):
        rlwe.encaps(pk[:-1])
    with pytest.raises(ValueError):
        rlwe.decaps(sk, ct[:-1])


def test_kem_rejects_a_well_formed_ciphertext_built_by_someone_who_knows_the_message():
    """The re-encryption check's real job (chosen-ciphertext safety).

    An attacker who picks m can build a ciphertext that decrypts to m but was not made with the
    coins derived from m. A KEM without the check would hand back a key the attacker can compute.
    """
    pk, sk = rlwe.keygen()
    m = b"\x07" * 32
    k_bar, _ = rlwe._g(m, rlwe._h(pk))
    forged = rlwe._pke_encrypt(pk, m, b"attacker-chosen-coins-0123456789!")
    assert rlwe._pke_decrypt(sk, forged) == m  # it really does decrypt to m
    attacker_key = rlwe._h(k_bar, rlwe._h(forged))
    assert rlwe.decaps(sk, forged) != attacker_key


def test_public_key_is_a_noisy_sample_not_an_exact_product():
    """t = a*s + e with e small and NOT zero. With e = 0 the secret would be public."""
    pk, sk = rlwe.keygen()
    rho, t = rlwe._split_pk(pk)
    a = ring.sample_uniform(rho, 0)
    s = ring.from_bytes(sk[:2 * ring.N])
    e = [ring.centered(x) for x in ring.sub(t, ring.mul(a, s))]
    assert any(e)
    assert all(abs(x) <= rlwe.ETA for x in e)
    # and s itself is small, as the scheme requires
    assert all(abs(ring.centered(c)) <= rlwe.ETA for c in s)