"""Show what crosses the connection during register and login.

    python scripts/wire_demo.py                      # runs the server in-process with a temp database
    python scripts/wire_demo.py http://localhost:8000   # against a running server (needs TLS in real use)

Nothing here is secret: the point is that the password, username and session token do not appear
in these bytes, and that two logins with the same password look completely different.
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import httpx  # noqa: E402

from pqchannel.client import PQClient  # noqa: E402

USER, PASSWORD = "demo_user", "correct horse battery staple"


def make_http():
    if len(sys.argv) > 1:
        return httpx.Client(base_url=sys.argv[1]), None
    os.environ["PQ_DB_PATH"] = tempfile.mktemp(suffix=".sqlite3")
    os.environ.setdefault("PQ_SCRYPT_N", "1024")
    from fastapi.testclient import TestClient

    from app.main import app

    cm = TestClient(app)
    return cm.__enter__(), cm


def main():
    http, cm = make_http()
    client = PQClient(http)
    try:
        client.register(USER, PASSWORD)
    except Exception as exc:  # already registered on a persistent server
        print("(register skipped:", exc, ")")
    token = client.login(USER, PASSWORD)
    client.login(USER, PASSWORD)
    print(f"{'request':<20}{'sent':>8}{'received':>10}  bytes the network carries (first 48 of the request body)")
    for w in client.wire:
        if w.path in ("/register", "/login"):
            print(f"{w.method + ' ' + w.path:<20}{len(w.request):>8}{len(w.response):>10}  {w.request[:48]!r}")
    blob = b"".join(w.request + w.response for w in client.wire if w.path in ("/register", "/login"))
    print()
    for label, needle in (("password", PASSWORD), ("username", USER), ("session token", token)):
        print(f"{label:<14} visible in the register/login traffic: {needle.encode() in blob}")
    logins = [w.request for w in client.wire if w.path == "/login"]
    print(f"two logins, same password, identical bytes: {logins[0] == logins[1]}")
    print("\nStill visible to an observer: that a login happened, when, how large, and the handshake id.")
    print("Not protected by this layer: the server's public key (TLS must authenticate the server).")
    if cm:
        cm.__exit__(None, None, None)


if __name__ == "__main__":
    main()