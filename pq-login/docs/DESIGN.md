# Design notes and sources

Each design decision below points to the source it rests on. Source tags like
[R09] refer to the list at the bottom. Sources marked **(from page)** were read
via the Wikipedia article on Learning with Errors; sources marked
**(not yet verified)** are cited from background knowledge and should be opened
and checked before this document is relied on or published.

## 1. Why a lattice signature at all

Login signatures today usually use ECDSA or Ed25519, whose security depends on
discrete-log problems that a large quantum computer would break. Lattice
schemes base their security on Learning With Errors (LWE) and related
problems, which have no known efficient quantum attack.

- LWE: recover a hidden secret `s` from noisy samples `(a, b ≈ <a, s> mod q)`.
  The decision version asks to tell such samples from uniform random ones. [W-LWE]
- Regev showed LWE is at least as hard as worst-case lattice problems under a
  quantum reduction. Peikert gave a classical reduction from a non-standard
  GapSVP variant. These are the reason the problem is trusted. [R09, P09] (from page)

## 2. Why ML-DSA specifically, and not "Ring-LWE signatures"

The Wikipedia article covers plain LWE and Ring-LWE. It does **not** cover
module-LWE, which is what ML-DSA is built on, so it cannot be the source for the
parameter choice. For that this project relies on:

- NIST FIPS 204, _Module-Lattice-Based Digital Signature Standard_ (ML-DSA),
  the standardized form of CRYSTALS-Dilithium. [FIPS204] (not yet verified)
- The design lineage: Lyubashevsky's Fiat-Shamir-with-aborts framework [L09]
  and the CRYSTALS-Dilithium paper [D18]. (not yet verified)
- Ring-LWE as the structured variant that makes these schemes efficient. [LPR13] (from page)

**Decision:** ML-DSA-65 (NIST security category 3). Public key 1952 bytes,
signature 3309 bytes, verified at runtime by `crypto.py`.

## 3. Do not implement the lattice primitives ourselves

The first-principles toy LWE scheme in the learning plan is for understanding
only. Production signing and verification use a library implementation of
FIPS 204. Reasons: side-channel leakage and parameter mistakes in hand-written
lattice code. [FIPS204] (not yet verified)

## 4. Protocol design: challenge-response with context binding

| Decision                                           | Reason                                                               |
| -------------------------------------------------- | -------------------------------------------------------------------- |
| Random single-use 32-byte challenge, 60 s TTL      | Prevents replay of captured signatures                               |
| Challenge burned on first use, even on failure     | One guess per challenge                                              |
| Signed message binds site id, username, challenge  | A signature is valid for one site and one account                    |
| FIPS 204 context string `pq-login/v1`              | Domain separation: the same key cannot be reused across applications |
| Identical error for unknown user and bad signature | No username enumeration                                              |
| Session tokens stored as SHA-256 hashes            | Database leak does not hand out live sessions                        |

These are standard challenge-response and session-management practices rather
than claims from a single source. The ML-DSA context parameter is defined in [FIPS204] (not yet verified).

## 5. Known open problems

See README. The most important are proof-of-possession at registration,
browser private-key storage, and rate limiting.

## 6. Learning path and where each source fits

1. Read [W-LWE] for the problem statement and intuition.
2. Read [R09] for the original encryption scheme; implement it as the toy scheme.
3. Read [LPR13] for the ring variant and why it is faster.
4. Read [FIPS204] alongside [L09] for how the signature in this project works.

## Sources

- **[W-LWE]** "Learning with errors." Wikipedia.
  https://en.wikipedia.org/wiki/Learning_with_errors
  (tertiary source; fetched copy dated 2026-11-30; use it to orient, then cite the primary papers)
- **[R09]** Regev, O. (2009). On lattices, learning with errors, random linear
  codes, and cryptography. _Journal of the ACM_. (Originally STOC 2005.) (from page)
- **[LPR13]** Lyubashevsky, V., Peikert, C., Regev, O. (2013). On ideal lattices
  and learning with errors over rings. _Journal of the ACM_. (from page)
- **[P09]** Peikert, C. (2009). Public-key cryptosystems from the worst-case
  shortest vector problem. _STOC 2009_. (from page)
- **[P14]** Peikert, C. (2014). Lattice cryptography for the Internet.
  IACR ePrint 2014/070. (from page)
- **[AD15]** Alkim, E., Ducas, L., Pöppelmann, T., Schwabe, P. (2015).
  Post-quantum key exchange: a new hope. IACR ePrint 2015/1092. (from page; relevant to the later hybrid key exchange idea)
- **[FIPS204]** NIST (2024). FIPS 204: Module-Lattice-Based Digital Signature
  Standard. (not yet verified; confirm title, date and current status at csrc.nist.gov)
- **[L09]** Lyubashevsky, V. (2009). Fiat-Shamir with aborts: applications to
  lattice and factoring-based signatures. _ASIACRYPT 2009_. (not yet verified)
- **[D18]** Ducas, L., et al. (2018). CRYSTALS-Dilithium: a lattice-based digital
  signature scheme. _IACR TCHES_. (not yet verified)
