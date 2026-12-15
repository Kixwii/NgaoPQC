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


def register_body(username, pk, sk, message=None, context=None):
    """A valid /register body: the public key plus a proof-of-possession signature."""
    message = message if message is not None else crypto.build_register_message(username, pk)
    sig = sign(sk, message, context=context or config.SIGNING_CONTEXT)
    return {"username": username, "public_key": b64(pk), "signature": b64(sig)}


def register(client, username="alice"):
    pk, sk = keygen()
    r = client.post("/register", json=register_body(username, pk, sk))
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
    pk, sk = keygen()
    assert client.post("/register", json=register_body("alice", pk, sk)).status_code == 409
    short = {"username": "carol", "public_key": b64(b"short"), "signature": b64(b"x")}
    assert client.post("/register", json=short).status_code == 400


def test_registration_requires_proof_of_possession(client):
    pk, sk = keygen()
    _, other_sk = keygen()
    # someone who only knows the public key cannot sign for it
    forged = register_body("alice", pk, other_sk)
    assert client.post("/register", json=forged).status_code == 400
    # a signature meant for another username does not transfer
    wrong_name = register_body("alice", pk, sk, message=crypto.build_register_message("mallory", pk))
    assert client.post("/register", json=wrong_name).status_code == 400
    # a signature over a different public key does not transfer
    pk2, _ = keygen()
    wrong_key = register_body("alice", pk, sk, message=crypto.build_register_message("alice", pk2))
    assert client.post("/register", json=wrong_key).status_code == 400
    # the wrong context string is rejected
    assert client.post("/register", json=register_body("alice", pk, sk, context=b"other-app")).status_code == 400
    # none of the failed attempts took the username, so the genuine registration still succeeds
    assert client.post("/register", json=register_body("alice", pk, sk)).status_code == 201


def test_login_signature_cannot_be_used_to_register_and_vice_versa(client):
    pk, sk = keygen()
    login_style = register_body("alice", pk, sk, message=crypto.build_message(b"\x00" * 32, "alice"))
    assert client.post("/register", json=login_style).status_code == 400
    # and a registration signature is not a valid login signature
    register(client, "bob")  # separate account so the key above stays unregistered
    pk_b, sk_b = keygen()
    reg_sig = sign(sk_b, crypto.build_register_message("alice", pk_b), context=config.SIGNING_CONTEXT)
    assert not crypto.verify_signature(pk_b, crypto.build_message(b"\x00" * 32, "alice"), reg_sig)


@pytest.mark.parametrize("name", ["alice\n", "alice ", " alice", "al", "a" * 33, "ali/ce", "alicé", "alice\x00"])
def test_usernames_with_odd_characters_are_rejected(client, name):
    """Includes the trailing-newline case that a plain `$` regex would let through."""
    pk, sk = keygen()
    r = client.post("/register", json=register_body(name, pk, sk))
    assert r.status_code == 400
    assert client.post("/login/challenge", json={"username": name}).status_code == 400


def test_missing_signature_is_a_validation_error(client):
    pk, _ = keygen()
    assert client.post("/register", json={"username": "alice", "public_key": b64(pk)}).status_code == 422


def test_register_and_login_messages_are_framed_unambiguously():
    # ("ab", "c") and ("a", "bc") must not collide: the length prefixes see to that
    a = crypto._frame([b"ab", b"c"])
    b = crypto._frame([b"a", b"bc"])
    assert a != b
    assert crypto.build_register_message("alice", b"k" * 10) != crypto.build_message(b"k" * 10, "alice")


def test_security_headers_on_api_responses_but_docs_stay_usable(client):
    r = client.get("/params")
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["referrer-policy"] == "no-referrer"
    assert r.headers["cache-control"] == "no-store"
    csp = r.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "frame-ancestors 'none'" in csp and "unsafe-inline" not in csp
    # Swagger UI needs inline script and a CDN, so /docs is exempt from the strict policy
    assert "content-security-policy" not in client.get("/docs").headers


def test_logout_invalidates_session(client):
    _, sk = register(client)
    ch = get_challenge(client)
    token = verify(client, ch, sign_challenge(sk, ch)).json()["token"]
    h = {"Authorization": f"Bearer {token}"}
    assert client.post("/logout", headers=h).status_code == 204
    assert client.get("/me", headers=h).status_code == 401