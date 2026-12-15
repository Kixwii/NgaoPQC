# PQ Login

Passwordless login using ML-DSA-65 (FIPS 204) challenge-response. The server
stores only public keys; there are no passwords to leak or hash.

Design decisions and their sources: [docs/DESIGN.md](docs/DESIGN.md).

## Run

```bash
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m uvicorn app.main:app --reload
```

Run the tests in a second terminal, with the venv active:

```bash
pytest -q
```

Then open <http://localhost:8000/> for the login page (the server serves `client/public`).
`localhost` is a secure context, so WebCrypto and IndexedDB work without HTTPS; any other
hostname needs HTTPS. The relying-party id the client signs over is the page's hostname, so
set `PQ_RP_ID` to match it.

`uvicorn` is installed into the virtual environment, so it is only on your
PATH after `source .venv/bin/activate`. Running `python -m uvicorn` avoids
PATH problems entirely.

## Browser client (`client/`)

The shipped bundle is committed, so running the app needs no Node. To rebuild or test:

```bash
cd client
npm install
npm run build     # rebuilds public/vendor/noble-ml-dsa.js and its .sha256
npm test          # 47 tests: protocol, vault, flows (no browser)
```

`pytest` additionally runs `tests/test_interop.py` (Node client against the live server) and
`tests/test_browser.py` (headless Chromium through Playwright). Both skip themselves if Node,
Playwright or Chromium are missing.

```
client/public/index.html, app.js, styles.css   UI wiring only, no inline script or style
client/public/src/protocol.js                  message framing and API client
client/public/src/mldsa.js                     thin wrapper over the vendored library
client/public/src/vault.js                     passphrase-encrypted seed (PBKDF2 + AES-GCM)
client/public/src/storage.js                   IndexedDB and in-memory stores
client/public/src/flows.js                     create account, sign in, backup, restore
client/public/vendor/                          bundled @noble/post-quantum + hash, versions, license
```

What the user experiences: create an account (key made in the browser, registration signed
as proof of possession), sign in with a passphrase, download a key backup, and restore it on
another browser or device. The passphrase never leaves the page.

## The math track (`lattice/`)

Teaching-only implementations of LWE, Ring-LWE (with the number-theoretic transform) and a
toy Fiat-Shamir-with-aborts signature, each with tests. They use toy parameters, make no
security claim, and are never imported by `app/`. Start with [docs/MATH.md](docs/MATH.md).

```bash
python -m lattice.demo      # the worked numbers quoted in the guide
pytest tests/test_lwe.py tests/test_ring.py tests/test_rlwe.py tests/test_signature.py -v
```

## Flow

1. `POST /register` with `{username, public_key}` (base64, 1952-byte ML-DSA-65 key)
2. `POST /login/challenge` with `{username}` returns a random 32-byte `challenge`
3. Client signs the message built by `GET /params` -> `message_format`, using the
   context string from `/params`
4. `POST /login/verify` with `{username, challenge, signature}` returns a session `token`
5. Use `Authorization: Bearer <token>` on `/me` and `/logout`

## Security properties implemented

- Challenges are random, single-use, expire after 60 s, and are bound to a username
- A challenge is burned on first use even if the signature is wrong (one guess each)
- The signed message binds the RP id, username and challenge; the FIPS 204 context
  string separates this app's signatures from any other use of the same key
- Unknown users and bad signatures return the same error; verification runs in both cases
- Session tokens are stored as SHA-256 hashes

## Known gaps (before calling this production)

- **Registration is open.** It now proves key possession, but anyone can claim a free username.
  Add email or invite verification
- No rate limiting on `/login/challenge` (the table can be filled by anyone)
- No TLS, CORS or cookie handling; add TLS in front of the app
- **Any script that runs on this origin can read the encrypted vault and watch the passphrase
  field.** The strict CSP is the defense; keep it, and never add third-party scripts to this page
- **The passphrase is the only protection for a stolen device or backup file.** The vault is
  offline-attackable, so a weak passphrase is a weak key (PBKDF2 at 600,000 iterations slows
  guessing, it does not stop it)
- **No account recovery beyond the backup file.** Browsers can evict IndexedDB (Safari does
  after about a week without a visit), so the backup is essential
- The browser library (`@noble/post-quantum` 0.8.0) states in its README that it has not been
  independently audited and does not claim constant-time execution. I have not checked whether
  the `pqcrypto` library on the server has had an independent audit. Find out before real users
  depend on either
- Usernames are case-sensitive, so `Alice` and `alice` are different accounts
- I did not check whether browsers ship native WebCrypto ML-DSA; if they do, it would remove
  the vendored library

## Next

Pick one: email or invite verification for registration, rate limiting, multiple keys per
account (so a lost device can be revoked), or a hybrid scheme that pairs ML-DSA with a classical
signature. In parallel, the exercises at the end of [docs/MATH.md](docs/MATH.md) extend the
math track.
