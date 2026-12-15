# Design notes and sources

Each design decision below points to the source it rests on. Source tags like
[R09] refer to the list at the bottom. Status tags:

- **(verified)**: the title, date, authors or values were read from the
  publisher's or index page on 2026-12-11.
- **(from page)**: read via the Wikipedia article on Learning with Errors.
- **(not yet verified)**: cited from background knowledge; open and check it
  before relying on it or publishing this document.

The math guide that explains the toy code is [MATH.md](MATH.md).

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

- NIST FIPS 204, _Module-Lattice-Based Digital Signature Standard_ (ML-DSA).
  [FIPS204] (verified: title, final status, August 13 2024 publication date,
  parameter table). That ML-DSA is the standardized form of CRYSTALS-Dilithium is
  background knowledge; the NIST page does not state it.
- The design lineage: Lyubashevsky's Fiat-Shamir-with-aborts framework [L09],
  the lattice signature of [GLP12], and the CRYSTALS-Dilithium paper [D18].
  (title and venue of [L09], [D18] seen in search results; [GLP12] verified)
- Ring-LWE as the structured variant that makes these schemes efficient. [LPR13] (from page)

**Decision:** ML-DSA-65 (NIST security category 3). Public key 1952 bytes,
signature 3309 bytes, verified at runtime by `crypto.py`.

FIPS 204 Table 1, as read from the PDF text on 2026-12-11 (the superscripts for
gamma1 were garbled in the extraction, so check those two against the PDF):

|                            | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
| -------------------------- | --------- | --------- | --------- |
| q                          | 8380417   | 8380417   | 8380417   |
| zeta (512th root of unity) | 1753      | 1753      | 1753      |
| tau                        | 39        | 49        | 60        |
| gamma1                     | 2^17      | 2^19      | 2^19      |
| (k, l)                     | (4, 4)    | (6, 5)    | (8, 7)    |
| eta                        | 2         | 4         | 2         |
| beta = tau \* eta          | 78        | 196       | 120       |
| omega                      | 80        | 55        | 75        |

## 3. Do not implement the lattice primitives ourselves

The first-principles toy LWE scheme in the learning plan is for understanding
only. Production signing and verification use a library implementation of
FIPS 204. Reasons: side-channel leakage and parameter mistakes in hand-written
lattice code. The toy implementations live in `lattice/` and are never imported
by `app/`. [FIPS204] (verified)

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
than claims from a single source. The ML-DSA context string (at most 255 bytes)
is described by the `pqcrypto` library documentation as the FIPS 204 domain-separation
parameter; I have not yet checked the wording in the FIPS 204 text itself.

## 5. Known open problems

See README. Proof-of-possession at registration and encrypted browser key storage are now
implemented (section 6). The most important remaining are open registration, rate limiting
and multiple keys per account.

## 6. Browser client

- **rp_id comes from `location.hostname`**, never from the server, and the client refuses to
  continue if `/params.rp_id` differs. A phishing site on another host therefore signs a
  message the real server will not accept.
- **Registration signs `["pq-login-register", rp_id, username, public_key]`** with the new key,
  under the same ML-DSA context string. A login signature cannot be replayed as a registration
  or vice versa, because the labels differ and each part is length-prefixed (2-byte big-endian).
- **Only the 32-byte seed is stored**, since under FIPS 204 the seed is the private key. It is
  encrypted with AES-256-GCM under a PBKDF2-HMAC-SHA256 key (600,000 iterations, 16-byte salt,
  12-byte IV). The AAD binds algorithm, username and public key, so a record cannot be
  relabelled. The same JSON is the on-device record and the downloadable backup.
  Passphrases are NFKC-normalised. The 600,000 figure follows common OWASP guidance for
  PBKDF2-SHA256; I did not re-verify the current number when writing this.
- **Wrong passphrase fails locally**, before any network call.
- **Library choice:** `@noble/post-quantum` 0.8.0, vendored and built reproducibly (the SHA-256
  of the bundle is committed). Interop with the server's `pqcrypto` was tested in both
  directions, including context separation. Its README says it is not independently audited and
  does not claim constant-time execution; a reproducibility study against NIST ACVP vectors
  exists, which is not an audit.
- **CSP** `default-src 'none'; script-src 'self'; ...` plus `nosniff`, `no-referrer` and
  `no-store`. This is the main defense for the vault, because storage is per-origin.
- **Not done:** non-extractable keys. WebCrypto cannot hold ML-DSA keys in a library like this,
  so the seed is briefly in JavaScript memory (zeroed after use, best effort).

## 7. Learning path and where each source fits

1. Read [W-LWE] for the problem statement and intuition, then MATH.md sections 1-2
   and `lattice/lwe.py` (run `pytest tests/test_lwe.py`).
2. Read [R09] for the original encryption scheme; compare with the toy scheme.
3. Read [LPR13] for the ring variant and why it is faster; MATH.md sections 3-5,
   `lattice/ring.py`, `lattice/rlwe.py`.
4. Read [L09] and [GLP12], then [FIPS204] alongside MATH.md section 6 and
   `lattice/signature.py` for how the signature in this project works.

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
  Standard. Final, August 13 2024. https://csrc.nist.gov/pubs/fips/204/final ;
  PDF https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf
  (verified 2026-12-11: title, status, date; Table 1 and the statement that
  zeta = 1753 is a 512th root of unity were read from the PDF text; only the
  first ~100,000 of 142,905 characters were read)
- **[L09]** Lyubashevsky, V. (2009). Fiat-Shamir with aborts: applications to
  lattice and factoring-based signatures. _ASIACRYPT 2009_.
  https://www.iacr.org/archive/asiacrypt2009/59120596/59120596.pdf
  (title and venue seen in search results on 2026-12-11; contents not read)
- **[GLP12]** Güneysu, T., Lyubashevsky, V., Pöppelmann, T. (2012). Practical
  lattice-based cryptography: a signature scheme for embedded systems. _CHES 2012_,
  LNCS 7428, pp. 530-547. https://link.springer.com/doi/10.1007/978-3-642-33027-8_31
  (verified 2026-12-11: title, authors, venue, abstract; the toy signature in
  `lattice/signature.py` follows its structure, not its parameters or compression)
- **[D18]** Ducas, L., et al. (2018). CRYSTALS-Dilithium: a lattice-based digital
  signature scheme. _IACR TCHES_ 2018(1), 238-268. https://doi.org/10.46586/TCHES.V2018.I1.238-268
  (title, venue and DOI seen in search results on 2026-12-11; contents not read)
- **[NOBLE]** paulmillr/noble-post-quantum v0.8.0 README and security section
  (read 2026-12-11: no independent audit, no constant-time claim; interop tested here).
- **[OWASP-PW]** OWASP Password Storage Cheat Sheet, PBKDF2 iteration guidance
  (not re-fetched while writing section 6; check the current figure).
