# PQ Login: lattice encryption, learned and used

Two layers:

- **`lattice/`**: toy LWE and Ring-LWE encryption, readable and tested. For learning only.
  Explained in [docs/MATH.md](docs/MATH.md).
- **`pqchannel/` + `app/`**: a login whose credentials are sealed with keys from a real
  **ML-KEM-768** exchange (FIPS 203), on top of TLS. Design, limits and sources in
  [docs/DESIGN.md](docs/DESIGN.md).

## Run

```bash
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m pytest -q                # run from this folder
python -m lattice.demo             # run the math package
python scripts/wire_demo.py        # observe the stream
python -m uvicorn app.main:app     # the server (put TLS in front of it)
```

Against a running server: `python scripts/wire_demo.py http://localhost:8000`.

Use `python -m pytest` (not bare `pytest`) and run it from the folder that contains `app/`.

## Using the client

```python
import httpx
from pqchannel.client import PQClient

client = PQClient(httpx.Client(base_url="https://your-host"))
client.register("alice", "a long passphrase here")
token = client.login("alice", "a long passphrase here")
print(client.me(token))
```

## Layout

```
lattice/      lwe.py ring.py rlwe.py demo.py     toy math (never imported by the rest)
pqchannel/    core.py client.py                  KEM + HKDF + AES-GCM, shared by both sides
app/          main.py handshakes.py passwords.py db.py config.py    server
scripts/      wire_demo.py
tests/        test_toy_lattice.py test_channel.py conftest.py
docs/         MATH.md DESIGN.md
```

## What it does not do (read before trusting it)

- It is **not a replacement for TLS**: the server's KEM key is not authenticated by this protocol.
- No rate limiting, email verification or password reset.
- The toy code in `lattice/` has no security and has not been reviewed.
- I did not check whether `pqcrypto` or `cryptography` have been independently audited.
