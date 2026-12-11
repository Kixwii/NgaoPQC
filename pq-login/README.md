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

`uvicorn` is installed into the virtual environment, so it is only on your
PATH after `source .venv/bin/activate`. Running `python -m uvicorn` avoids
PATH problems entirely.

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

- **Registration is unauthenticated and proves nothing about key possession.** Add a
  proof-of-possession signature at register time, plus email or invite verification
- No rate limiting on `/login/challenge` (the table can be filled by anyone)
- No TLS, CORS or cookie handling; add them in front of the app
- Private-key storage in the browser is the unsolved part (next step)
- Account recovery: losing the key means losing the account
- The library (`pqcrypto`) has not had a formal audit; review it before real users depend on it

## Next

Browser client: key generation and signing in JS, with the private key kept
non-extractable or encrypted at rest.
