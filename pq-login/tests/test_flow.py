import base64
import time

import pytest
from fastapi.testclient import TestClient
from pqcrypto.sign.ml_dsa_65 import keygen, sign

from app import config, crypto, db
from app.main import app


def b64(x: bytes) -> str:
    return base64.b64encode(x).decode()


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DB_PATH", str(tmp_path / "test.sqlite3"))
    with TestClient(app) as c:
        yield c


def register(client, username="alice"):
    pk, sk = keygen()
    r = client.post("/register", json={"username": username, "public_key": b64(pk)})
    assert r.status_code == 201
    return pk, sk


def get_challenge(client, username="alice") -> bytes:
    r = client.post("/login/challenge", json={"username": username})
    assert r.status_code == 200
    return base64.b64decode(r.json()["challenge"])


def sign_challenge(sk, challenge, username="alice", context=None):
    msg = crypto.build_message(challenge, username)
    return sign(sk, msg, context=context or config.SIGNING_CONTEXT)


def verify(client, challenge, sig, username="alice"):
    return client.post(
        "/login/verify",
        json={"username": username, "challenge": b64(challenge), "signature": b64(sig)},
    )


def test_happy_path(client):
    _, sk = register(client)
    ch = get_challenge(client)
    r = verify(client, ch, sign_challenge(sk, ch))
    assert r.status_code == 200
    token = r.json()["token"]
    me = client.get("/me", headers={"Authorization": f"Bearer {token}"})
    assert me.json() == {"username": "alice"}


def test_replay_rejected(client):
    _, sk = register(client)
    ch = get_challenge(client)
    sig = sign_challenge(sk, ch)
    assert verify(client, ch, sig).status_code == 200
    assert verify(client, ch, sig).status_code == 401


def test_wrong_key_rejected(client):
    register(client)
    _, other_sk = keygen()
    ch = get_challenge(client)
    assert verify(client, ch, sign_challenge(other_sk, ch)).status_code == 401


def test_wrong_context_rejected(client):
    _, sk = register(client)
    ch = get_challenge(client)
    assert verify(client, ch, sign_challenge(sk, ch, context=b"other-app")).status_code == 401


def test_signature_for_other_user_rejected(client):
    _, sk_a = register(client, "alice")
    register(client, "bob")
    ch = get_challenge(client, "bob")
    # alice signs bob's challenge but claims to be bob
    assert verify(client, ch, sign_challenge(sk_a, ch, "bob"), "bob").status_code == 401


def test_challenge_cannot_be_used_by_other_user(client):
    _, sk_a = register(client, "alice")
    _, sk_b = register(client, "bob")
    ch = get_challenge(client, "alice")
    # bob tries to redeem alice's challenge with his own valid signature
    assert verify(client, ch, sign_challenge(sk_b, ch, "bob"), "bob").status_code == 401


def test_expired_challenge_rejected(client, monkeypatch):
    _, sk = register(client)
    ch = get_challenge(client)
    real = time.time()
    monkeypatch.setattr(db, "_now", lambda: real + config.CHALLENGE_TTL_SECONDS + 5)
    assert verify(client, ch, sign_challenge(sk, ch)).status_code == 401


def test_unknown_user_looks_like_bad_signature(client):
    ch = get_challenge(client, "ghost")
    r = verify(client, ch, bytes(crypto.SIGNATURE_SIZE), "ghost")
    assert r.status_code == 401
    assert r.json()["detail"] == "authentication failed"


def test_bad_failed_attempt_burns_challenge(client):
    _, sk = register(client)
    ch = get_challenge(client)
    assert verify(client, ch, bytes(crypto.SIGNATURE_SIZE)).status_code == 401
    # the genuine signature no longer works: one guess per challenge
    assert verify(client, ch, sign_challenge(sk, ch)).status_code == 401


def test_duplicate_username_and_bad_key(client):
    register(client)
    pk, _ = keygen()
    assert client.post("/register", json={"username": "alice", "public_key": b64(pk)}).status_code == 409
    assert client.post("/register", json={"username": "carol", "public_key": b64(b"short")}).status_code == 400


def test_logout_invalidates_session(client):
    _, sk = register(client)
    ch = get_challenge(client)
    token = verify(client, ch, sign_challenge(sk, ch)).json()["token"]
    h = {"Authorization": f"Bearer {token}"}
    assert client.post("/logout", headers=h).status_code == 204
    assert client.get("/me", headers=h).status_code == 401